/*
 * Minimal C test shell compiled against `nativewarden.h` and the static library by `tests/c.rs`.
 *
 * Exercises the core FFI contract without a server: context pointer, main-loop dispatch queue,
 * snapshot polling on change notifications, commands, null safety, and clean shutdown.
 *
 * Usage: shell <data directory> <expected version>
 */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION Lock;
static void lock_init(Lock *lock) { InitializeCriticalSection(lock); }
static void lock_take(Lock *lock) { EnterCriticalSection(lock); }
static void lock_give(Lock *lock) { LeaveCriticalSection(lock); }
static void pause_for(unsigned milliseconds) { Sleep(milliseconds); }
#else
#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <time.h>
typedef pthread_mutex_t Lock;
static void lock_init(Lock *lock) { pthread_mutex_init(lock, NULL); }
static void lock_take(Lock *lock) { pthread_mutex_lock(lock); }
static void lock_give(Lock *lock) { pthread_mutex_unlock(lock); }
static void pause_for(unsigned milliseconds) {
  struct timespec time;
  time.tv_sec = milliseconds / 1000;
  time.tv_nsec = (long)(milliseconds % 1000) * 1000000L;
  nanosleep(&time, NULL);
}
#endif

#include <stdio.h>
#include <string.h>

#include "nativewarden.h"

#define CHECK(condition)                                                              \
  do {                                                                                \
    if (!(condition)) {                                                               \
      fprintf(stderr, "%s:%d: assertion failed: %s\n", __FILE__, __LINE__, #condition); \
      exit(1);                                                                        \
    }                                                                                 \
  } while (0)

/* ---------------------------------------------------------------------------------------- */
/* Shell callback & dispatch queue                                                          */
/* ---------------------------------------------------------------------------------------- */

#define QUEUE_SIZE 64

typedef struct Call {
  void (*function)(void *);
  void *argument;
} Call;

/* State passed via `NwAppOptions.context`. */
typedef struct Shell {
  Lock lock;
  /* Callbacks queued for the main thread (guarded by `lock` because core threads enqueue). */
  Call queue[QUEUE_SIZE];
  size_t queued;
  unsigned dispatched;
  /* Number of change notifications delivered on the main thread. */
  unsigned announced;
} Shell;

/* Runs on the main thread via `dispatch`. */
static void on_change(void *context) {
  Shell *shell = context;
  shell->announced += 1;
}

/* Schedules `function(argument)` on the simulated main loop. */
static void dispatch(void *context, void (*function)(void *), void *argument) {
  Shell *shell = context;
  lock_take(&shell->lock);
  /* Dropping an overflow entry is safe because notifications coalesce and merely signal a
   * state change. */
  if (shell->queued < QUEUE_SIZE) {
    shell->queue[shell->queued].function = function;
    shell->queue[shell->queued].argument = argument;
    shell->queued += 1;
  }
  shell->dispatched += 1;
  lock_give(&shell->lock);
}

/* Drains and executes all queued main-thread callbacks. */
static void turn(Shell *shell) {
  Call calls[QUEUE_SIZE];
  size_t count, index;
  lock_take(&shell->lock);
  count = shell->queued;
  memcpy(calls, shell->queue, count * sizeof(Call));
  shell->queued = 0;
  lock_give(&shell->lock);
  for (index = 0; index < count; index++) {
    calls[index].function(calls[index].argument);
  }
}

static unsigned dispatched(Shell *shell) {
  unsigned count;
  lock_take(&shell->lock);
  count = shell->dispatched;
  lock_give(&shell->lock);
  return count;
}

/* Pumps the main loop until `wanted(snapshot)` returns true (timing out after 30 seconds),
 * taking a new snapshot only after a change notification arrives. */
static void wait_for(Shell *shell, const NwApp *app, const char *what,
                     bool (*wanted)(const NwSnapshot *)) {
  unsigned seen = shell->announced - 1;
  int turns;
  for (turns = 0; turns < 6000; turns++) {
    turn(shell);
    if (shell->announced != seen) {
      NwSnapshot *snapshot = nw_app_snapshot(app);
      bool there = wanted(snapshot);
      seen = shell->announced;
      nw_snapshot_free(snapshot);
      if (there) {
        return;
      }
    }
    pause_for(5);
  }
  fprintf(stderr, "timed out waiting for %s\n", what);
  exit(1);
}

/* ---------------------------------------------------------------------------------------- */
/* Snapshot predicates                                                                      */
/* ---------------------------------------------------------------------------------------- */

static bool settled_with(const NwSnapshot *snapshot, NwProblem problem) {
  return nw_snapshot_activity(snapshot) == NW_ACTIVITY_IDLE &&
         nw_snapshot_problem(snapshot) == problem;
}

static bool no_problem(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NONE);
}

static bool network_problem(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NETWORK);
}

static bool not_logged_in(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_NOT_LOGGED_IN);
}

static bool invalid_input(const NwSnapshot *snapshot) {
  return settled_with(snapshot, NW_PROBLEM_INVALID_INPUT);
}

static bool searching_for_abc(const NwSnapshot *snapshot) {
  return strcmp(nw_snapshot_search(snapshot), "abc") == 0;
}

/* ---------------------------------------------------------------------------------------- */

int main(int argc, char **argv) {
  static Shell shell;
  NwAppOptions options;
  NwApp *app;
  NwSnapshot *first;
  NwSnapshot *snapshot;
  char *error = NULL;
  uint64_t revision, items_revision, detail_revision;
  uint32_t seconds_left = 0;
  unsigned calls;
  /* A picture of an area of the screen two pixels square, each pixel four bytes, with
     padded rows. */
  static const uint8_t pixels[2 * 12] = {0};
  const NwPicture picture = {pixels, 2, 2, 12};

  if (argc != 3) {
    fprintf(stderr, "usage: %s <data directory> <expected version>\n", argv[0]);
    return 2;
  }
  lock_init(&shell.lock);

  CHECK(strcmp(nw_version(), argv[2]) == 0);
  CHECK(strlen(nw_default_server()) > 0);
  CHECK(!nw_server_is_unencrypted(nw_default_server()));
  CHECK(nw_server_is_unencrypted("http://vault.example.com"));
  CHECK(!nw_server_is_unencrypted(NULL));

  memset(&options, 0, sizeof options);
  options.data_dir = argv[1];
  options.on_change = on_change;
  options.dispatch = dispatch;
  options.context = &shell;
  app = nw_app_new(&options, &error);
  if (app == NULL) {
    fprintf(stderr, "nw_app_new failed: %s\n", error != NULL ? error : "no error message");
    nw_string_free(error);
    return 1;
  }
  CHECK(error == NULL);

  /* Fresh app: logged out, with safe default values from every accessor. */
  first = nw_app_snapshot(app);
  CHECK(first != NULL);
  CHECK(nw_snapshot_screen(first) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_activity(first) == NW_ACTIVITY_IDLE);
  CHECK(nw_snapshot_problem(first) == NW_PROBLEM_NONE);
  CHECK(nw_snapshot_problem_message(first) == NULL);
  CHECK(nw_snapshot_challenge(first) == NW_CHALLENGE_NONE);
  CHECK(nw_snapshot_two_factor_count(first) == 0);
  CHECK(nw_snapshot_two_factor_provider(first, 0) == NW_TWO_FACTOR_PROVIDER_OTHER);
  CHECK(nw_snapshot_email(first) == NULL);
  CHECK(nw_snapshot_server(first) == NULL);
  CHECK(nw_snapshot_last_sync(first) == -1);
  CHECK(strcmp(nw_snapshot_search(first), "") == 0);
  CHECK(nw_snapshot_item_count(first) == 0);
  CHECK(nw_snapshot_item_id(first, 0) == NULL);
  CHECK(nw_snapshot_item_name(first, 0) == NULL);
  CHECK(nw_snapshot_item_subtitle(first, 0) == NULL);
  CHECK(nw_snapshot_item_kind(first, 0) == NW_ITEM_KIND_OTHER);
  CHECK(!nw_snapshot_item_favorite(first, 0));
  CHECK(!nw_snapshot_has_detail(first));
  CHECK(nw_snapshot_detail_id(first) == NULL);
  CHECK(nw_snapshot_detail_name(first) == NULL);
  CHECK(nw_snapshot_detail_kind(first) == NW_ITEM_KIND_OTHER);
  CHECK(!nw_snapshot_detail_favorite(first));
  CHECK(nw_snapshot_detail_folder(first) == NULL);
  CHECK(nw_snapshot_detail_organization(first) == NULL);
  CHECK(nw_snapshot_detail_field_count(first) == 0);
  CHECK(nw_snapshot_detail_field_role(first, 0) == NW_FIELD_ROLE_CUSTOM);
  CHECK(nw_snapshot_detail_field_label(first, 0) == NULL);
  CHECK(nw_snapshot_detail_field_value(first, 0) == NULL);
  CHECK(!nw_snapshot_detail_field_concealed(first, 0));
  CHECK(!nw_snapshot_detail_trashed(first));
  /* Read-only and editor closed while logged out. */
  CHECK(nw_snapshot_scope(first) == NW_SCOPE_ALL);
  CHECK(!nw_snapshot_can_change(first));
  CHECK(nw_snapshot_editing(first) == NW_EDITING_NONE);
  CHECK(nw_snapshot_draft_revision(first) == 0);
  CHECK(!nw_snapshot_draft_changed(first));
  CHECK(!nw_snapshot_draft_can_save(first));
  CHECK(nw_app_draft(app) == NULL);
  CHECK(nw_app_clear_clipboard_seconds(app) == 90);
  revision = nw_snapshot_revision(first);
  items_revision = nw_snapshot_items_revision(first);
  detail_revision = nw_snapshot_detail_revision(first);

  /* Commands return immediately and report asynchronous outcomes through the dispatch queue.
   * Port 9 is unreachable, so this fails without needing a test server. */
  nw_app_set_login_server(app, "http://127.0.0.1:9");
  nw_app_login(app, "nobody@example.com", "x");
  wait_for(&shell, app, "network error", network_problem);
  CHECK(shell.announced > 0);
  CHECK(dispatched(&shell) > 0);
  snapshot = nw_app_snapshot(app);
  CHECK(nw_snapshot_revision(snapshot) > revision);
  CHECK(nw_snapshot_screen(snapshot) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_problem_message(snapshot) != NULL);
  CHECK(strlen(nw_snapshot_problem_message(snapshot)) > 0);
  /* List and detail revisions are monotonic. */
  CHECK(nw_snapshot_items_revision(snapshot) >= items_revision);
  CHECK(nw_snapshot_detail_revision(snapshot) >= detail_revision);
  nw_snapshot_free(snapshot);
  /* Earlier snapshots remain immutable. */
  CHECK(nw_snapshot_revision(first) == revision);
  CHECK(nw_snapshot_problem(first) == NW_PROBLEM_NONE);

  /* Commands invoked while logged out report appropriate problems. */
  nw_app_cancel_login(app);
  wait_for(&shell, app, "problem cleared", no_problem);
  nw_app_unlock(app, "x");
  wait_for(&shell, app, "not logged in after unlock", not_logged_in);
  nw_app_lock(app);
  wait_for(&shell, app, "problem cleared after lock", no_problem);
  nw_app_sync(app);
  wait_for(&shell, app, "not logged in after sync", not_logged_in);
  nw_app_answer_code(app, "000000");
  wait_for(&shell, app, "invalid input for unsolicited code", invalid_input);
  nw_app_cancel_login(app);
  wait_for(&shell, app, "problem cleared again", no_problem);
  nw_app_choose_two_factor(app, 0);
  wait_for(&shell, app, "invalid input for two-factor selection", invalid_input);
  nw_app_cancel_login(app);
  wait_for(&shell, app, "problem cleared a third time", no_problem);
  nw_app_request_email_code(app);
  wait_for(&shell, app, "invalid input for email code request", invalid_input);

  /* Editing and mutation commands also reject logged-out state safely. */
  nw_app_new_item(app, NW_ITEM_KIND_LOGIN);
  wait_for(&shell, app, "not logged in for new item", not_logged_in);
  nw_app_save(app);
  wait_for(&shell, app, "invalid input for save without draft", invalid_input);
  nw_app_edit_selected(app);
  wait_for(&shell, app, "not logged in for edit", not_logged_in);
  nw_app_trash_selected(app);
  wait_for(&shell, app, "invalid input for trash with no selection", invalid_input);
  nw_app_restore_selected(app);
  nw_app_delete_selected(app);
  nw_app_set_favorite(app, true);
  /* Draft mutations are ignored when the editor is closed. */
  nw_app_draft_set_name(app, "x");
  nw_app_draft_set_value(app, 0, "x");
  nw_app_draft_set_label(app, 0, "x");
  nw_app_draft_set_concealed(app, 0, true);
  nw_app_draft_add_field(app, NW_FIELD_ROLE_URI);
  nw_app_draft_remove_field(app, 0);
  nw_app_draft_set_folder(app, NULL);
  nw_app_draft_set_favorite(app, false);
  nw_app_draft_generate_password(app);
  nw_app_draft_scan_totp(app, &picture);
  nw_app_draft_scan_totp(app, NULL);
  CHECK(nw_app_draft(app) == NULL);
  nw_app_set_scope(app, NW_SCOPE_TRASH);
  nw_app_cancel_edit(app);
  wait_for(&shell, app, "problem cleared a fourth time", no_problem);

  nw_app_set_search(app, "abc");
  wait_for(&shell, app, "search query updated", searching_for_abc);
  nw_app_select(app, "no-such-item");
  nw_app_select(app, NULL);
  CHECK(nw_app_reveal(app, "no-such-item", 0) == NULL);
  CHECK(nw_app_totp(app, "no-such-item", &seconds_left, NULL) == NULL);
  nw_app_logout(app);

  /* Null handles and strings return safe defaults instead of crashing. */
  nw_app_set_login_server(NULL, NULL);
  nw_app_set_login_server(app, NULL);
  nw_app_login(NULL, NULL, NULL);
  nw_app_login(app, NULL, NULL);
  CHECK(nw_app_snapshot(NULL) == NULL);
  CHECK(nw_snapshot_screen(NULL) == NW_SCREEN_LOGGED_OUT);
  CHECK(nw_snapshot_search(NULL) == NULL);
  CHECK(nw_app_reveal(NULL, NULL, 0) == NULL);
  CHECK(nw_app_totp(app, NULL, NULL, NULL) == NULL);
  nw_app_save(NULL);
  nw_app_set_scope(NULL, NW_SCOPE_ALL);
  nw_app_draft_set_value(NULL, 0, NULL);
  CHECK(nw_app_draft(NULL) == NULL);
  CHECK(nw_draft_name(NULL) == NULL);
  CHECK(nw_draft_folder(NULL) == NULL);
  CHECK(nw_draft_kind(NULL) == NW_ITEM_KIND_OTHER);
  CHECK(nw_draft_field_count(NULL) == 0);
  CHECK(nw_draft_field_role(NULL, 0) == NW_FIELD_ROLE_CUSTOM);
  CHECK(nw_draft_field_value(NULL, 0) == NULL);
  CHECK(nw_draft_folder_count(NULL) == 0);
  CHECK(!nw_draft_can_add(NULL, NW_FIELD_ROLE_CUSTOM));
  CHECK(!nw_draft_field_can_remove(NULL, 0));
  CHECK(nw_snapshot_scope(NULL) == NW_SCOPE_ALL);
  CHECK(nw_snapshot_editing(NULL) == NW_EDITING_NONE);
  nw_draft_free(NULL);
  nw_snapshot_free(NULL);
  nw_string_free(NULL);
  nw_app_free(NULL);

  /* Free the app while a login is in flight. No further callbacks may be dispatched after
   * `nw_app_free` returns, and earlier snapshots remain valid until freed. */
  nw_app_login(app, "nobody@example.com", "x");
  nw_app_free(app);
  calls = dispatched(&shell);
  pause_for(200);
  CHECK(dispatched(&shell) == calls);
  CHECK(nw_snapshot_screen(first) == NW_SCREEN_LOGGED_OUT);
  nw_snapshot_free(first);

  puts("ok");
  return 0;
}
