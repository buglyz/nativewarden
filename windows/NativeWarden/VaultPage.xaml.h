#pragma once

#include "VaultPage.g.h"
#include "Core.h"
#include "ItemEditor.xaml.h"
#include "ItemRow.h"
#include "SettingsView.xaml.h"

namespace winrt::NativeWarden::implementation
{
    // Unlocked vault view: navigation sidebar, filtered item list, item detail pane,
    // item editor, settings, and password generator. All filtering, ordering, field
    // grouping, command enablement, and reprompt rules come from the core; this page
    // renders snapshots and forwards user actions.
    struct VaultPage : VaultPageT<VaultPage>
    {
        VaultPage()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~VaultPage();

        // Clears the current item selection (called on Escape). Returns true if cleared.
        bool LetGoOfSelection();
        // Switches back from Settings or Password Generator to the vault item list.
        void ShowList();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnPlaceChosen(Microsoft::UI::Xaml::Controls::NavigationView const&, Microsoft::UI::Xaml::Controls::NavigationViewSelectionChangedEventArgs const&);
        void OnPlaceInvoked(Microsoft::UI::Xaml::Controls::NavigationView const&, Microsoft::UI::Xaml::Controls::NavigationViewItemInvokedEventArgs const&);
        void OnItemChosen(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);
        void OnListKey(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::Input::KeyRoutedEventArgs const&);
        void OnNewMenuOpening(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&);
        void OnRenameFolder(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDeleteFolder(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCopyLink(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRemoveSendPassword(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnEdit(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTypeIntoApp(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnFavorite(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnAttach(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnTrash(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRestore(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnDelete(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        // Rendered state for a single detail field row.
        struct FieldRow
        {
            size_t index{ 0 };
            NwFieldRole role{ NW_FIELD_ROLE_CUSTOM };
            NwValueKind kind{ NW_VALUE_KIND_TEXT };
            bool isConcealed{ false };
            bool isRevealed{ false };
            // Plaintext value supplied by the core for non-concealed fields.
            std::wstring plain;
            Microsoft::UI::Xaml::Controls::TextBlock value{ nullptr };
            Microsoft::UI::Xaml::Controls::TextBlock time{ nullptr };
            // Countdown ring for TOTP verification codes.
            Microsoft::UI::Xaml::Controls::ProgressRing ring{ nullptr };
            Microsoft::UI::Xaml::Controls::FontIcon revealIcon{ nullptr };
            Microsoft::UI::Xaml::Controls::Button revealButton{ nullptr };
            Microsoft::UI::Xaml::Controls::Button copyButton{ nullptr };
            // Remaining validity (in seconds) of the displayed TOTP code.
            uint32_t secondsLeft{ 0 };
        };

        // Rendered state for a password-history row.
        struct PastRow
        {
            bool isRevealed{ false };
            Microsoft::UI::Xaml::Controls::TextBlock value{ nullptr };
            Microsoft::UI::Xaml::Controls::FontIcon revealIcon{ nullptr };
            Microsoft::UI::Xaml::Controls::Button revealButton{ nullptr };
            Microsoft::UI::Xaml::Controls::Button copyButton{ nullptr };
        };

        void Update();
        // Updates item command bar, status line, and error banner from the snapshot.
        void ShowCommands(nw::Snapshot const& snapshot);
        void ShowStatus(nw::Snapshot const& snapshot);
        // Adds a titled card section or divider row to the detail pane.
        Microsoft::UI::Xaml::Controls::StackPanel AddCard(hstring const& title);
        void AddDivider(Microsoft::UI::Xaml::Controls::StackPanel const& rows);
        void AddPastPassword(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void AddAttachment(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void ShowPast(size_t index);
        void CopyPast(size_t index);
        void SaveAttachment(size_t index);
        // Renders per-key SSH setup actions (save public key file, copy SSH config snippet).
        void AddSshSetup();
        void SaveSshPublicKey();
        void CopySshConfig();
        // Prompts for a new or renamed folder name (`current` empty when creating).
        winrt::fire_and_forget AskFolderName(std::wstring current);
        void ShowPlaces(nw::Snapshot const& snapshot);
        void ShowItems(nw::Snapshot const& snapshot);
        void ShowDetail(nw::Snapshot const& snapshot);
        void AddField(Microsoft::UI::Xaml::Controls::StackPanel const& rows, nw::Snapshot const& snapshot, size_t index);
        void FollowPasswordAsk(nw::Snapshot const& snapshot);
        winrt::fire_and_forget AskForPassword(std::wstring itemName, bool wasWrong);

        // Checks with the core whether `wanted` can run immediately; if reprompt is
        // required, opens the password dialog and executes once granted.
        void Want(NwWanted wanted, size_t index = 0);
        // Executes a previously permitted action on the selected item.
        void Perform(NwWanted wanted, size_t index);
        void ToggleReveal(size_t field);
        void ShowField(size_t field);
        void CopyField(size_t field);
        void ShowValue(FieldRow& row);
        void ShowCode(FieldRow& row);
        void OnSecond();
        // Briefly shows a checkmark on a Copy button (preserving text if `besideWords` is set).
        void ConfirmCopied(Microsoft::UI::Xaml::Controls::Button const& button, Microsoft::UI::Xaml::Controls::FontIcon const& besideWords = nullptr);
        void EndConfirmation();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Guard to ignore programmatic selection events while syncing from snapshot.
        bool m_isApplying{ false };

        bool m_hasShown{ false };
        // Local navigation state for Settings and Password Generator views.
        bool m_isShowingSettings{ false };
        bool m_isShowingGenerator{ false };
        // Tracks whether the editor was open on the previous render so externally opened
        // drafts (e.g. from SavePanel) automatically switch back to the vault view.
        bool m_wasEditing{ false };
        uint64_t m_placesRevision{ 0 };
        uint64_t m_itemsRevision{ 0 };
        uint64_t m_detailRevision{ 0 };
        Windows::Foundation::Collections::IObservableVector<Windows::Foundation::IInspectable> m_rows{ nullptr };
        // Sidebar NavigationViewItems indexed to match the core's place list.
        std::vector<Microsoft::UI::Xaml::Controls::NavigationViewItem> m_places;

        // Currently displayed item ID and rendered detail rows.
        std::wstring m_itemId;
        std::vector<FieldRow> m_fields;
        std::vector<PastRow> m_past;
        // Attachment action buttons kept in sync with snapshot.Can(...).
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_saveButtons;
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_removeButtons;
        // Per-key SSH setup controls and inline save-error banner.
        std::vector<Microsoft::UI::Xaml::Controls::Button> m_sshButtons;
        Microsoft::UI::Xaml::Controls::FontIcon m_sshCopyIcon{ nullptr };
        Microsoft::UI::Xaml::Controls::InfoBar m_sshProblem{ nullptr };
        // Decoded website favicons cached by host until the core's icons revision changes.
        std::map<std::wstring, Microsoft::UI::Xaml::Media::ImageSource> m_icons;
        uint64_t m_iconsRevision{ 0 };
        Microsoft::UI::Xaml::Media::ImageSource IconOf(std::wstring const& host);
        // Detail header icon container and metadata so newly fetched icons can swap in
        // without rebuilding the whole detail pane.
        Microsoft::UI::Xaml::Controls::Grid m_detailPicture{ nullptr };
        std::wstring m_detailIconHost;
        hstring m_detailGlyph;
        Microsoft::UI::Xaml::Media::Brush m_detailTile{ nullptr };
        void ShowDetailPicture();
        // Items in the "+ New" menu paired with their enabling core commands.
        std::vector<std::pair<Microsoft::UI::Xaml::Controls::MenuFlyoutItem, NwCommand>> m_makes;
        Microsoft::UI::Xaml::DispatcherTimer m_clock{ nullptr };
        winrt::event_token m_tick{};
        // Active "Copied" checkmark feedback state and reset timer.
        Microsoft::UI::Xaml::Controls::Button m_copied{ nullptr };
        Microsoft::UI::Xaml::Controls::FontIcon m_copiedBesideWords{ nullptr };
        Microsoft::UI::Xaml::DispatcherTimer m_confirming{ nullptr };
        winrt::event_token m_confirmed{};

        // Active master-password reprompt dialog and retry timer.
        Microsoft::UI::Xaml::Controls::ContentDialog m_question{ nullptr };
        Microsoft::UI::Dispatching::DispatcherQueueTimer m_askAgain{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct VaultPage : VaultPageT<VaultPage, implementation::VaultPage>
    {
    };
}
