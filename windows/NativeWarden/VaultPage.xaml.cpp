#include "pch.h"
#include "VaultPage.xaml.h"
#if __has_include("VaultPage.g.cpp")
#include "VaultPage.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Documents.h>
#include <winrt/Windows.System.h>
#include <winrt/Windows.UI.ViewManagement.h>

#include "Clipboard.h"
#include "Desktop.h"
#include "Layout.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    namespace
    {
        // Placeholder masks for concealed values and TOTP codes.
        constexpr wchar_t Concealed[] = L"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022";
        constexpr wchar_t ConcealedCode[] = L"\u2022\u2022\u2022 \u2022\u2022\u2022";
        // Glyphs for the Copy button (default and brief "copied" checkmark).
        constexpr wchar_t CopyGlyph[] = L"\uE8C8";
        constexpr wchar_t CopiedGlyph[] = L"\uE73E";

        // Icon-only Button with tooltip, accessible name, and AutomationId.
        Button PictureButton(std::wstring_view glyph, hstring const& does, hstring const& id, Style const& style)
        {
            FontIcon icon;
            icon.Glyph(glyph);
            icon.FontSize(16);
            Button button;
            button.Content(icon);
            button.Style(style);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            return button;
        }

        // Looks up a theme brush resource safely and clones SolidColorBrush instances so they
        // never share cross-window visual affinity or throw on lookup failure.
        Media::Brush ThemeBrush(wchar_t const* name)
        {
            try
            {
                auto found = Application::Current().Resources().TryLookup(box_value(name));
                if (auto solid = found ? found.try_as<Media::SolidColorBrush>() : Media::SolidColorBrush{ nullptr })
                {
                    return Media::SolidColorBrush{ solid.Color() };
                }
                return found ? found.try_as<Media::Brush>() : Media::Brush{ nullptr };
            }
            catch (hresult_error const&)
            {
                return nullptr;
            }
        }

        // Adds subtle Fluent pointer-over background feedback to a row inside a FieldCard,
        // leaving High Contrast themes untouched so system contrast stays intact.
        void EnableRowHover(Grid const& row)
        {
            row.Background(Media::SolidColorBrush{ Windows::UI::Color{ 0, 0, 0, 0 } });
            row.PointerEntered([](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                try
                {
                    if (Windows::UI::ViewManagement::AccessibilitySettings{}.HighContrast())
                    {
                        return;
                    }
                    if (auto brush = ThemeBrush(L"SubtleFillColorSecondaryBrush"))
                    {
                        if (auto grid = sender.try_as<Grid>())
                        {
                            grid.Background(brush);
                        }
                    }
                }
                catch (hresult_error const&)
                {
                }
            });
            row.PointerExited([](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                if (auto grid = sender.try_as<Grid>())
                {
                    grid.Background(Media::SolidColorBrush{ Windows::UI::Color{ 0, 0, 0, 0 } });
                }
            });
        }
    }

    VaultPage::~VaultPage()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void VaultPage::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Apply shared sidebar and list widths so MainWindow's search box aligns above.
        Places().OpenPaneLength(nw::PaneWidth);
        ListColumn().Width(GridLengthHelper::FromPixels(nw::ListWidth));
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_rows = single_threaded_observable_vector<Windows::Foundation::IInspectable>();
        Items().ItemsSource(m_rows);
        // 1-second countdown timer for displayed TOTP verification codes.
        m_clock = DispatcherTimer{};
        m_clock.Interval(std::chrono::seconds{ 1 });
        m_tick = m_clock.Tick([this](auto&&, auto&&) { OnSecond(); });
        m_confirming = DispatcherTimer{};
        m_confirming.Interval(std::chrono::milliseconds{ 1500 });
        m_confirmed = m_confirming.Tick([this](auto&&, auto&&) { EndConfirmation(); });
        // Retry timer when another ContentDialog is active during a reprompt request.
        m_askAgain = DispatcherQueue().CreateTimer();
        m_askAgain.Interval(std::chrono::milliseconds{ 200 });
        m_askAgain.IsRepeating(false);
        m_askAgain.Tick([weak = get_weak()](auto&&, auto&&)
        {
            if (auto self = weak.get(); self && self->m_core)
            {
                self->FollowPasswordAsk(self->m_core->Take());
            }
        });
        // Populate the "+ New" menu: vault item types, Sends, and New Folder.
        NewMenu().Items().Clear();
        m_makes.clear();
        auto offer = [this](hstring const& text, hstring const& glyph, std::wstring_view tag, NwCommand command, std::function<void()> make)
        {
            MenuFlyoutItem item;
            item.Text(text);
            FontIcon icon;
            icon.Glyph(glyph);
            item.Icon(icon);
            AutomationProperties::SetAutomationId(item, hstring{ L"New" + std::wstring{ tag } });
            item.Click([this, make = std::move(make)](auto&&, auto&&)
            {
                if (m_core)
                {
                    make();
                }
            });
            NewMenu().Items().Append(item);
            m_makes.emplace_back(item, command);
        };
        auto kinds = nw_item_kind_count();
        for (size_t at = 0; at < kinds; ++at)
        {
            auto kind = nw_item_kind(at);
            offer(nw::Name(kind), nw::Glyph(kind), nw::Tag(kind), NW_COMMAND_NEW_ITEM, [this, kind] { m_core->NewItem(kind); });
        }
        NewMenu().Items().Append(MenuFlyoutSeparator{});
        for (auto kind : { NW_ITEM_KIND_TEXT_SEND, NW_ITEM_KIND_FILE_SEND })
        {
            offer(nw::Name(kind), nw::Glyph(kind), nw::Tag(kind), NW_COMMAND_NEW_SEND, [this, kind] { m_core->NewSend(kind); });
        }
        NewMenu().Items().Append(MenuFlyoutSeparator{});
        offer(nw::Word(L"NewFolder"), L"\uE8F4", L"Folder", NW_COMMAND_NEW_FOLDER, [this] { AskFolderName({}); });
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void VaultPage::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_clock)
        {
            m_clock.Stop();
            m_clock.Tick(m_tick);
        }
        if (m_confirming)
        {
            m_confirming.Stop();
            m_confirming.Tick(m_confirmed);
            m_copied = nullptr;
        }
        if (m_askAgain)
        {
            m_askAgain.Stop();
        }
        if (m_question)
        {
            std::exchange(m_question, nullptr).Hide();
        }
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
    }

    // Navigation and selection handlers

    void VaultPage::OnPlaceChosen(NavigationView const&, NavigationViewSelectionChangedEventArgs const& args)
    {
        if (m_isApplying || !m_core)
        {
            return;
        }
        if (args.IsSettingsSelected())
        {
            m_isShowingSettings = true;
            m_isShowingGenerator = false;
        }
        else if (args.SelectedItem() == GeneratorItem())
        {
            // Switch to the standalone Password Generator page in the sidebar footer.
            m_isShowingSettings = false;
            m_isShowingGenerator = true;
        }
        else if (auto place = args.SelectedItem().try_as<NavigationViewItem>())
        {
            // Return to the vault view (if an editor is open, the core keeps the current
            // place active and this simply reveals the editor again).
            m_isShowingSettings = false;
            m_isShowingGenerator = false;
            m_core->ChoosePlace(unbox_value<uint32_t>(place.Tag()));
        }
        // Re-render even if the core's place didn't change (e.g., returning from Settings).
        Update();
    }

    void VaultPage::OnPlaceInvoked(NavigationView const&, NavigationViewItemInvokedEventArgs const& args)
    {
        // Clicking Settings while already on a settings subpage returns to Settings home.
        if (args.IsSettingsInvoked() && m_isShowingSettings)
        {
            Settings().ShowHome();
        }
    }

    // Switches back to the vault item list (used by Ctrl+F from Settings or Generator).
    void VaultPage::ShowList()
    {
        if (!m_isShowingSettings && !m_isShowingGenerator)
        {
            return;
        }
        m_isShowingSettings = false;
        m_isShowingGenerator = false;
        Update();
    }

    // Clears item selection when allowed by the core and while the vault view is visible.
    bool VaultPage::LetGoOfSelection()
    {
        if (!m_core || m_isShowingSettings || m_isShowingGenerator)
        {
            return false;
        }
        if (!m_core->Take().Can(NW_COMMAND_DESELECT))
        {
            return false;
        }
        m_core->Select({});
        return true;
    }

    void VaultPage::OnItemChosen(Windows::Foundation::IInspectable const&, SelectionChangedEventArgs const&)
    {
        if (m_isApplying || !m_core)
        {
            return;
        }
        if (auto row = Items().SelectedItem().try_as<NativeWarden::ItemRow>())
        {
            m_core->Select(row.Id());
        }
    }

    // Core state updates

    void VaultPage::Update()
    {
        auto snapshot = m_core->Take();
        if (snapshot.Screen() != NW_SCREEN_UNLOCKED)
        {
            // Vault locked or logged out; MainWindow is about to switch pages.
            return;
        }
        auto raw = snapshot.get();

        m_isApplying = true;
        if (!m_hasShown || m_placesRevision != nw_snapshot_places_revision(raw))
        {
            m_placesRevision = nw_snapshot_places_revision(raw);
            ShowPlaces(snapshot);
        }
        // If an editor opens externally (e.g., Edit from the browser SavePanel) while
        // viewing Settings or Generator, switch back to the vault view to show it.
        auto opensEditor = nw_snapshot_editing(raw) != NW_EDITING_NONE;
        if (opensEditor && !m_wasEditing)
        {
            m_isShowingSettings = false;
            m_isShowingGenerator = false;
        }
        m_wasEditing = opensEditor;
        // Show whichever top-level pane is active and notify MainWindow for the search box.
        auto showsVault = !m_isShowingSettings && !m_isShowingGenerator;
        nw::ListIsInSight(showsVault);
        Settings().Visibility(m_isShowingSettings ? Visibility::Visible : Visibility::Collapsed);
        Generator().Visibility(m_isShowingGenerator ? Visibility::Visible : Visibility::Collapsed);
        VaultView().Visibility(showsVault ? Visibility::Visible : Visibility::Collapsed);
        // Sync sidebar selection with current view/place.
        auto current = nw_snapshot_place_current(raw);
        if (m_isShowingSettings)
        {
            if (Places().SelectedItem() != Places().SettingsItem())
            {
                Places().SelectedItem(Places().SettingsItem());
            }
        }
        else if (m_isShowingGenerator)
        {
            if (Places().SelectedItem() != GeneratorItem())
            {
                Places().SelectedItem(GeneratorItem());
            }
        }
        else if (current < m_places.size())
        {
            if (Places().SelectedItem() != m_places[current])
            {
                Places().SelectedItem(m_places[current]);
            }
        }
        else if (Places().SelectedItem())
        {
            Places().SelectedItem(nullptr);
        }

        // Clear the local icon cache whenever newly fetched website favicons arrive.
        auto iconsChanged = m_hasShown && m_iconsRevision != nw_snapshot_icons_revision(raw);
        m_iconsRevision = nw_snapshot_icons_revision(raw);
        if (iconsChanged)
        {
            m_icons.clear();
        }
        auto itemsChanged = !m_hasShown || m_itemsRevision != nw_snapshot_items_revision(raw);
        auto detailChanged = !m_hasShown || m_detailRevision != nw_snapshot_detail_revision(raw);
        m_itemsRevision = nw_snapshot_items_revision(raw);
        m_detailRevision = nw_snapshot_detail_revision(raw);
        if (itemsChanged)
        {
            ShowItems(snapshot);
        }
        if (itemsChanged || detailChanged)
        {
            // Keep list selection synchronized with the selected detail item ID.
            auto selected = snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{};
            int32_t at = -1;
            for (uint32_t index = 0; !selected.empty() && index < m_rows.Size(); ++index)
            {
                if (m_rows.GetAt(index).as<NativeWarden::ItemRow>().Id() == selected)
                {
                    at = static_cast<int32_t>(index);
                    break;
                }
            }
            if (Items().SelectedIndex() != at)
            {
                Items().SelectedIndex(at);
            }
        }
        if (detailChanged)
        {
            ShowDetail(snapshot);
        }
        if (iconsChanged)
        {
            // Swap newly fetched icons into existing rows/header without rebuilding them.
            if (!itemsChanged)
            {
                for (auto const& row : m_rows)
                {
                    auto listed = row.as<NativeWarden::ItemRow>();
                    listed.Icon(IconOf(std::wstring{ listed.IconHost() }));
                }
            }
            if (!detailChanged)
            {
                ShowDetailPicture();
            }
        }
        m_hasShown = true;
        m_isApplying = false;

        ShowCommands(snapshot);
        ShowStatus(snapshot);
        FollowPasswordAsk(snapshot);
    }

    // Sync command visibility (`Offers`) and enabled state (`Can`) from the core.
    void VaultPage::ShowCommands(nw::Snapshot const& snapshot)
    {
        auto show = [&snapshot](Microsoft::UI::Xaml::Controls::Control const& button, NwCommand command)
        {
            button.Visibility(snapshot.Offers(command) ? Visibility::Visible : Visibility::Collapsed);
            button.IsEnabled(snapshot.Can(command));
        };
        show(CommandEdit(), NW_COMMAND_EDIT);
        show(CommandTypeIntoApp(), NW_COMMAND_TYPE_INTO_APP);
        show(CommandFavorite(), NW_COMMAND_TOGGLE_FAVORITE);
        show(CommandAttach(), NW_COMMAND_ATTACH_FILE);
        show(CommandCopyLink(), NW_COMMAND_COPY_SEND_LINK);
        show(CommandRemovePassword(), NW_COMMAND_REMOVE_SEND_PASSWORD);
        show(CommandTrash(), NW_COMMAND_MOVE_TO_TRASH);
        show(CommandRestore(), NW_COMMAND_RESTORE);
        show(CommandDelete(), NW_COMMAND_DELETE);
        auto isFavorite = snapshot.HasDetail() && nw_snapshot_detail_favorite(snapshot.get());
        CommandFavorite().IsChecked(isFavorite);
        if (auto star = CommandFavorite().Icon().try_as<FontIcon>())
        {
            star.Glyph(isFavorite ? L"\uE735" : L"\uE734");
        }
        // Only show the CommandBar overflow button when an overflow command is offered.
        auto hasMore = snapshot.Offers(NW_COMMAND_ATTACH_FILE) || snapshot.Offers(NW_COMMAND_REMOVE_SEND_PASSWORD);
        ItemCommands().OverflowButtonVisibility(hasMore ? CommandBarOverflowButtonVisibility::Visible : CommandBarOverflowButtonVisibility::Collapsed);
        // Enable "+ New" if any creation command is available; show folder menu only in a folder.
        NewButton().IsEnabled(
            snapshot.Can(NW_COMMAND_NEW_ITEM) || snapshot.Can(NW_COMMAND_NEW_SEND) || snapshot.Can(NW_COMMAND_NEW_FOLDER));
        FolderButton().Visibility(
            nw_snapshot_scope(snapshot.get()) == NW_SCOPE_FOLDER ? Visibility::Visible : Visibility::Collapsed);
        FolderRename().IsEnabled(snapshot.Can(NW_COMMAND_RENAME_FOLDER));
        FolderDelete().IsEnabled(snapshot.Can(NW_COMMAND_DELETE_FOLDER));
        // Disable sidebar places individually while editing (since disabling the whole
        // NavigationView would disable Settings/Generator too). If the user navigated to
        // Settings or Generator while an editor is open, keep the active place enabled so
        // they can click back to the editor.
        auto canChoosePlace = snapshot.Can(NW_COMMAND_CHOOSE_PLACE);
        auto isAway = m_isShowingSettings || m_isShowingGenerator;
        auto current = nw_snapshot_place_current(snapshot.get());
        for (size_t at = 0; at < m_places.size(); ++at)
        {
            auto leadsBack = isAway && (at == current || current >= m_places.size());
            m_places[at].IsEnabled(canChoosePlace || leadsBack);
        }

        // Swap the detail pane for the editor while editing, and lock list selection.
        auto isEditing = nw_snapshot_editing(snapshot.get()) != NW_EDITING_NONE;
        auto shows = [](bool is) { return is ? Visibility::Visible : Visibility::Collapsed; };
        Editor().Visibility(shows(isEditing));
        ItemCommands().Visibility(shows(snapshot.HasDetail() && !isEditing));
        DetailScroll().Visibility(shows(snapshot.HasDetail() && !isEditing));
        NothingChosen().Visibility(shows(!snapshot.HasDetail() && !isEditing));
        Items().IsEnabled(!isEditing);
        for (auto const& button : m_saveButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_SAVE_ATTACHMENT));
        }
        for (auto const& button : m_removeButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_REMOVE_ATTACHMENT));
        }
        for (auto const& button : m_sshButtons)
        {
            button.IsEnabled(snapshot.Can(NW_COMMAND_SET_UP_SSH));
        }
    }

    // Updates the vault status bar and error InfoBar from the snapshot.
    void VaultPage::ShowStatus(nw::Snapshot const& snapshot)
    {
        hstring line;
        switch (snapshot.Status())
        {
        case NW_STATUS_LINE_BUSY:
            line = nw::Name(snapshot.Activity());
            break;
        case NW_STATUS_LINE_SYNCED:
            line = nw::Word(L"StatusSynced", nw::Moment(nw_snapshot_last_sync(snapshot.get())));
            break;
        case NW_STATUS_LINE_PROBLEM:
        case NW_STATUS_LINE_NOTHING:
            break;
        }
        Status().Text(line);

        auto problem = snapshot.Problem();
        if (problem == NW_PROBLEM_NONE)
        {
            ProblemBar().IsOpen(false);
        }
        else
        {
            ProblemBar().Title(nw::Summary(problem));
            ProblemBar().Message(snapshot.ProblemDetail());
            ProblemBar().IsOpen(true);
        }
    }

    // Builds the sidebar navigation items and section headers in core-specified order.
    void VaultPage::ShowPlaces(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto listed = Places().MenuItems();
        listed.Clear();
        m_places.clear();

        auto count = nw_snapshot_place_count(raw);
        auto section = NW_PLACE_SECTION_EVERYTHING;
        for (size_t index = 0; index < count; ++index)
        {
            auto part = nw_snapshot_place_section(raw, index);
            if (index > 0 && part != section)
            {
                auto heading = nw::Heading(part);
                if (heading.empty())
                {
                    listed.Append(NavigationViewItemSeparator{});
                }
                else
                {
                    NavigationViewItemHeader header;
                    header.Content(box_value(heading));
                    listed.Append(header);
                }
            }
            section = part;

            auto scope = nw_snapshot_place_scope(raw, index);
            auto kind = nw_snapshot_place_kind(raw, index);
            // Folders and collections use their vault names; built-in scopes use localized labels.
            auto name = nw::Wide(nw_snapshot_place_name(raw, index));
            if (name.empty())
            {
                name = nw::Wide(nw_snapshot_place_folder(raw, index));
            }
            if (name.empty())
            {
                name = nw::Name(scope, kind);
            }

            NavigationViewItem place;
            place.Content(box_value(hstring{ name }));
            FontIcon icon;
            icon.Glyph(nw::Glyph(scope, kind));
            place.Icon(icon);
            // Omit zero badges to avoid visual clutter.
            if (auto has = nw_snapshot_place_items(raw, index); has > 0)
            {
                InfoBadge items;
                items.Style(nw::Styled(L"PlaceCount"));
                items.Value(static_cast<int32_t>(has));
                place.InfoBadge(items);
            }
            place.Tag(box_value(static_cast<uint32_t>(index)));
            AutomationProperties::SetAutomationId(place, L"Place" + to_hstring(static_cast<uint32_t>(index)));
            listed.Append(place);
            m_places.push_back(place);
        }
    }

    // Returns the cached website favicon for `host`, querying the core once per icon revision.
    Media::ImageSource VaultPage::IconOf(std::wstring const& host)
    {
        if (host.empty())
        {
            return nullptr;
        }
        auto known = m_icons.find(host);
        if (known == m_icons.end())
        {
            known = m_icons.emplace(host, nw::Picture(m_core->Icon(host))).first;
        }
        return known->second;
    }

    // Renders the detail header tile: website favicon on a neutral tile, or fallback type
    // glyph in white on the item type's accent tile color.
    void VaultPage::ShowDetailPicture()
    {
        if (!m_detailPicture)
        {
            return;
        }
        m_detailPicture.Children().Clear();
        Border tile;
        if (auto icon = IconOf(m_detailIconHost))
        {
            tile.Style(nw::Styled(L"QuietTile"));
            Image picture;
            picture.Source(icon);
            picture.Width(32);
            picture.Height(32);
            AutomationProperties::SetAutomationId(picture, L"DetailIcon");
            tile.Child(picture);
        }
        else
        {
            tile.Background(m_detailTile);
            // Fully qualify CornerRadius to avoid shadowing by Control::CornerRadius().
            tile.CornerRadius(winrt::Microsoft::UI::Xaml::CornerRadius{ 12, 12, 12, 12 });
            FontIcon picture;
            picture.Glyph(m_detailGlyph);
            picture.FontSize(26);
            picture.Foreground(Media::SolidColorBrush{ Windows::UI::Color{ 255, 255, 255, 255 } });
            tile.Child(picture);
        }
        m_detailPicture.Children().Append(tile);
    }

    void VaultPage::ShowItems(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        // Update the list column heading with the active scope name.
        auto current = nw_snapshot_place_current(raw);
        if (current < nw_snapshot_place_count(raw))
        {
            auto scopeName = nw::Wide(nw_snapshot_place_name(raw, current));
            if (scopeName.empty())
            {
                scopeName = nw::Wide(nw_snapshot_place_folder(raw, current));
            }
            if (scopeName.empty())
            {
                scopeName = nw::Name(nw_snapshot_place_scope(raw, current), nw_snapshot_place_kind(raw, current));
            }
            ScopeHeading().Text(scopeName);
        }
        else
        {
            ScopeHeading().Text(nw::Name(nw_snapshot_scope(raw), nw_snapshot_scope_kind(raw)));
        }

        m_rows.Clear();
        auto count = nw_snapshot_item_count(raw);
        for (size_t index = 0; index < count; ++index)
        {
            auto kind = nw_snapshot_item_kind(raw, index);
            // Use the core-provided subtitle, falling back to the item type name.
            auto second = nw::Wide(nw_snapshot_item_subtitle(raw, index));
            // Optional website host for fetching the item's favicon.
            auto host = nw::Wide(nw_snapshot_item_icon(raw, index));
            m_rows.Append(make<ItemRow>(
                hstring{ nw::Wide(nw_snapshot_item_id(raw, index)) },
                hstring{ nw::Wide(nw_snapshot_item_name(raw, index)) },
                second.empty() ? nw::Name(kind) : hstring{ second },
                nw::Glyph(kind),
                nw::Tile(kind),
                hstring{ host },
                IconOf(host),
                nw_snapshot_item_favorite(raw, index)));
        }

        // Display empty-state text when the list has no items or no search matches.
        switch (nw_snapshot_items_empty(raw))
        {
        case NW_EMPTINESS_NOTHING_THERE:
            NothingListed().Text(nw::EmptyWord(nw_snapshot_scope(raw), nw_snapshot_scope_kind(raw)));
            NothingListed().Visibility(Visibility::Visible);
            break;
        case NW_EMPTINESS_NOTHING_FOUND:
            NothingListed().Text(nw::Word(L"NothingFound", snapshot.Search()));
            NothingListed().Visibility(Visibility::Visible);
            break;
        case NW_EMPTINESS_NO:
            NothingListed().Visibility(Visibility::Collapsed);
            break;
        }
    }

    void VaultPage::ShowDetail(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        m_clock.Stop();
        m_confirming.Stop();
        m_copied = nullptr;
        m_fields.clear();
        m_past.clear();
        m_saveButtons.clear();
        m_removeButtons.clear();
        m_sshButtons.clear();
        m_sshCopyIcon = nullptr;
        m_sshProblem = nullptr;
        m_detailPicture = nullptr;
        Detail().Children().Clear();

        auto isAnother = m_itemId != (snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{});
        m_itemId = snapshot.HasDetail() ? snapshot.DetailId() : std::wstring{};
        if (!snapshot.HasDetail())
        {
            return;
        }
        if (isAnother)
        {
            DetailScroll().ChangeView(nullptr, 0.0, nullptr, true);
        }
        auto style = [](wchar_t const* name) { return nw::Styled(name); };

        // Item header: icon tile, item name, and metadata line (type, folder, org, trash).
        auto kind = nw_snapshot_detail_kind(raw);
        Grid header;
        header.ColumnSpacing(16);
        header.Margin(Thickness{ 0, 4, 0, 16 });
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        header.ColumnDefinitions().Append(narrow);
        header.ColumnDefinitions().Append(ColumnDefinition{});
        m_detailPicture = Grid{};
        m_detailPicture.Width(56);
        m_detailPicture.Height(56);
        m_detailPicture.VerticalAlignment(VerticalAlignment::Center);
        m_detailIconHost = nw::Wide(nw_snapshot_detail_icon(raw));
        m_detailGlyph = nw::Glyph(kind);
        m_detailTile = nw::Tile(kind);
        ShowDetailPicture();
        header.Children().Append(m_detailPicture);
        StackPanel titles;
        TextBlock name;
        name.Text(nw::Wide(nw_snapshot_detail_name(raw)));
        name.Style(nw::Styled(L"TitleTextBlockStyle"));
        name.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(name, L"DetailName");
        titles.Children().Append(name);
        std::wstring where{ nw::Name(kind) };
        for (auto part : { nw::Wide(nw_snapshot_detail_folder(raw)), nw::Wide(nw_snapshot_detail_organization(raw)) })
        {
            if (!part.empty())
            {
                where += L" \u00B7 " + part;
            }
        }
        if (nw_snapshot_detail_trashed(raw))
        {
            where += L" \u00B7 " + std::wstring{ nw::Word(L"DetailInTrash") };
        }
        TextBlock place;
        place.Text(where);
        place.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(place, L"DetailPlace");
        titles.Children().Append(place);
        titles.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(titles, 1);
        header.Children().Append(titles);
        Detail().Children().Append(header);

        // Group consecutive fields from the same core field group into a single card.
        StackPanel rows{ nullptr };
        auto group = NW_FIELD_GROUP_MAIN;
        auto count = nw_snapshot_detail_field_count(raw);
        for (size_t index = 0; index < count; ++index)
        {
            auto of = nw_snapshot_detail_field_group(raw, index);
            if (!rows || of != group)
            {
                group = of;
                if (auto title = nw::Title(group); !title.empty())
                {
                    TextBlock heading;
                    heading.Text(title);
                    heading.Style(style(L"GroupHeading"));
                    Detail().Children().Append(heading);
                }
                rows = StackPanel{};
                Border card;
                card.Style(style(L"FieldCard"));
                card.Child(rows);
                Detail().Children().Append(card);
            }
            else
            {
                Border divider;
                divider.Style(style(L"FieldDivider"));
                rows.Children().Append(divider);
            }
            AddField(rows, snapshot, index);
        }

        // Per-key SSH configuration card right below the key fields when applicable.
        if (snapshot.Offers(NW_COMMAND_SET_UP_SSH))
        {
            AddSshSetup();
        }

        // Additional sections: attachments, password history, collections, and timestamps.
        if (auto files = nw_snapshot_detail_attachment_count(raw); files > 0)
        {
            auto card = AddCard(nw::Word(L"GroupAttachments"));
            for (size_t index = 0; index < files; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                AddAttachment(card, snapshot, index);
            }
        }
        if (auto past = nw_snapshot_detail_past_password_count(raw); past > 0)
        {
            auto card = AddCard(nw::Word(L"GroupPasswordHistory"));
            for (size_t index = 0; index < past; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                AddPastPassword(card, snapshot, index);
            }
        }
        if (auto collections = nw_snapshot_detail_collection_count(raw); collections > 0)
        {
            auto card = AddCard(nw::Word(L"GroupCollections"));
            for (size_t index = 0; index < collections; ++index)
            {
                if (index > 0)
                {
                    AddDivider(card);
                }
                TextBlock collection;
                collection.Text(nw::Wide(nw_snapshot_detail_collection_name(raw, index)));
                collection.Style(style(L"FieldValue"));
                collection.Margin(Thickness{ 16, 12, 16, 12 });
                AutomationProperties::SetAutomationId(collection, L"Collection" + to_hstring(static_cast<uint32_t>(index)));
                card.Children().Append(collection);
            }
        }
        std::wstring dates;
        if (auto created = nw_snapshot_detail_created(raw); created > 0)
        {
            dates = nw::Word(L"DetailCreated", nw::Moment(created));
        }
        if (auto revised = nw_snapshot_detail_revised(raw); revised > 0)
        {
            dates += dates.empty() ? L"" : L" \u00B7 ";
            dates += nw::Word(L"DetailChanged", nw::Moment(revised));
        }
        if (!dates.empty())
        {
            TextBlock when;
            when.Text(dates);
            when.Style(style(L"FieldLabel"));
            when.Margin(Thickness{ 0, 8, 0, 0 });
            when.TextWrapping(TextWrapping::Wrap);
            AutomationProperties::SetAutomationId(when, L"DetailDates");
            Detail().Children().Append(when);
        }
    }

    StackPanel VaultPage::AddCard(hstring const& title)
    {
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        TextBlock heading;
        heading.Text(title);
        heading.Style(style(L"GroupHeading"));
        Detail().Children().Append(heading);
        StackPanel rows;
        Border card;
        card.Style(style(L"FieldCard"));
        card.Child(rows);
        Detail().Children().Append(card);
        return rows;
    }

    void VaultPage::AddDivider(StackPanel const& rows)
    {
        Border divider;
        divider.Style(nw::Styled(L"FieldDivider"));
        rows.Children().Append(divider);
    }

    // Attachment row: filename, size, Save button, and Remove button.
    void VaultPage::AddAttachment(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Attachment" + std::to_wstring(index) + L"." + part }; };

        Grid line;
        line.Padding(Thickness{ 16, 12, 10, 12 });
        line.ColumnSpacing(8);
        EnableRowHover(line);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock name;
        name.Text(nw::Wide(nw_snapshot_detail_attachment_name(raw, index)));
        name.Style(style(L"FieldValue"));
        AutomationProperties::SetAutomationId(name, named(L"Name"));
        texts.Children().Append(name);
        if (auto bytes = nw_snapshot_detail_attachment_size(raw, index); bytes >= 0)
        {
            TextBlock size;
            size.Text(nw::Size(bytes));
            size.Style(style(L"FieldLabel"));
            AutomationProperties::SetAutomationId(size, named(L"Size"));
            texts.Children().Append(size);
        }
        line.Children().Append(texts);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        if (snapshot.Offers(NW_COMMAND_SAVE_ATTACHMENT))
        {
            auto save = PictureButton(L"\uE74E", nw::Word(L"ActionSaveCopy"), named(L"Save"), style(L"FieldButton"));
            save.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_SAVE_ATTACHMENT, index); });
            buttons.Children().Append(save);
            m_saveButtons.push_back(save);
        }
        if (snapshot.Offers(NW_COMMAND_REMOVE_ATTACHMENT))
        {
            auto remove = PictureButton(L"\uE74D", nw::Word(L"ActionRemove"), named(L"Remove"), style(L"FieldButton"));
            remove.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_REMOVE_ATTACHMENT, index); });
            buttons.Children().Append(remove);
            m_removeButtons.push_back(remove);
        }
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
    }

    // Password history row: replacement timestamp, concealed value, Reveal and Copy buttons.
    void VaultPage::AddPastPassword(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Past" + std::to_wstring(index) + L"." + part }; };

        Grid line;
        line.Padding(Thickness{ 16, 12, 10, 12 });
        line.ColumnSpacing(8);
        EnableRowHover(line);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        PastRow row;
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        TextBlock label;
        auto replaced = nw_snapshot_detail_past_password_date(raw, index);
        label.Text(replaced >= 0 ? nw::Word(L"PastUntil", nw::Moment(replaced)) : nw::Word(L"PastEarlier"));
        label.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(label, named(L"Label"));
        texts.Children().Append(label);
        row.value = TextBlock{};
        row.value.Text(Concealed);
        row.value.Style(style(L"FieldValueFixed"));
        AutomationProperties::SetAutomationId(row.value, named(L"Value"));
        texts.Children().Append(row.value);
        line.Children().Append(texts);

        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        row.revealButton = PictureButton(L"\uE7B3", nw::Word(L"ActionShow"), named(L"Reveal"), style(L"FieldButton"));
        row.revealIcon = row.revealButton.Content().as<FontIcon>();
        row.revealButton.Click([this, index](auto&&, auto&&)
        {
            if (index < m_past.size() && m_past[index].isRevealed)
            {
                // Hiding an already-revealed password needs no core authorization.
                m_past[index].isRevealed = false;
                m_past[index].value.Text(Concealed);
                m_past[index].revealIcon.Glyph(L"\uE7B3");
                auto does = nw::Word(L"ActionShow");
                ToolTipService::SetToolTip(m_past[index].revealButton, box_value(does));
                AutomationProperties::SetName(m_past[index].revealButton, does);
                return;
            }
            Want(NW_WANTED_SHOW_PAST_PASSWORD, index);
        });
        buttons.Children().Append(row.revealButton);
        row.copyButton = PictureButton(CopyGlyph, nw::Word(L"ActionCopy"), named(L"Copy"), style(L"FieldButton"));
        row.copyButton.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_COPY_PAST_PASSWORD, index); });
        buttons.Children().Append(row.copyButton);
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);
        m_past.push_back(std::move(row));
    }

    void VaultPage::ShowPast(size_t index)
    {
        if (index >= m_past.size())
        {
            return;
        }
        if (auto password = m_core->PastPassword(m_itemId, index))
        {
            auto& row = m_past[index];
            row.isRevealed = true;
            nw::ShowSecret(row.value, *password);
            row.revealIcon.Glyph(L"\uED1A");
            auto does = nw::Word(L"ActionHide");
            ToolTipService::SetToolTip(row.revealButton, box_value(does));
            AutomationProperties::SetName(row.revealButton, does);
        }
    }

    void VaultPage::CopyPast(size_t index)
    {
        if (index >= m_past.size())
        {
            return;
        }
        auto password = m_core->PastPassword(m_itemId, index);
        if (password && nw::Copy(*password, true, m_core->ClearClipboardSeconds()))
        {
            ConfirmCopied(m_past[index].copyButton);
        }
    }

    // Prompts for a save destination and asks the core to download the attachment there.
    // The suggested filename is sanitized by the core (with a localized fallback if empty).
    void VaultPage::SaveAttachment(size_t index)
    {
        auto raw = m_core->Take();
        if (index >= nw_snapshot_detail_attachment_count(raw.get()))
        {
            return;
        }
        auto name = nw::Wide(nw_snapshot_detail_attachment_save_name(raw.get(), index));
        if (name.empty())
        {
            name = nw::Word(L"AttachmentFallbackName");
        }
        // Defer opening the modal file dialog so the button click handler returns promptly
        // (avoids blocking UI Automation / screen readers).
        DispatcherQueue().TryEnqueue([weak = get_weak(), index, name, itemId = m_itemId]
        {
            auto self = weak.get();
            if (!self || !self->m_core || self->m_itemId != itemId)
            {
                return;
            }
            if (auto path = nw::ChooseWhereToSave(name))
            {
                // Verify the same item is still selected before saving.
                if (self->m_core && self->m_itemId == itemId)
                {
                    self->m_core->SaveAttachment(index, *path);
                }
            }
        });
    }

    // Item-level actions

    void VaultPage::OnListKey(Windows::Foundation::IInspectable const&, Input::KeyRoutedEventArgs const& args)
    {
        // Delete key moves the selected item to Trash when allowed by the core.
        if (args.Key() == Windows::System::VirtualKey::Delete && m_core && m_core->Take().Can(NW_COMMAND_MOVE_TO_TRASH))
        {
            args.Handled(true);
            Want(NW_WANTED_TRASH);
        }
    }

    void VaultPage::OnNewMenuOpening(Windows::Foundation::IInspectable const&, Windows::Foundation::IInspectable const&)
    {
        // Refresh "+ New" menu item enabled states against the current snapshot.
        if (m_core)
        {
            auto snapshot = m_core->Take();
            for (auto const& [item, command] : m_makes)
            {
                item.IsEnabled(snapshot.Can(command));
            }
        }
    }

    void VaultPage::OnRenameFolder(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            AskFolderName(nw::Wide(nw_snapshot_scope_folder(m_core->Take().get())));
        }
    }

    void VaultPage::OnDeleteFolder(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Core triggers a confirmation dialog handled by MainWindow.
        if (m_core)
        {
            m_core->DeleteFolder(nw::Wide(nw_snapshot_scope_folder(m_core->Take().get())));
        }
    }

    winrt::fire_and_forget VaultPage::AskFolderName(std::wstring current)
    {
        auto alive = get_strong();
        auto isNew = current.empty();

        TextBox name;
        name.Header(box_value(nw::Word(L"FolderDialogName")));
        name.Text(current);
        name.SelectAll();
        AutomationProperties::SetAutomationId(name, L"FolderName");

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(isNew ? L"FolderDialogNew" : L"FolderDialogRename")));
        question.Content(name);
        question.PrimaryButtonText(nw::Word(isNew ? L"FolderDialogCreate" : L"FolderDialogRenameConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);

        auto answer = ContentDialogResult::None;
        try
        {
            answer = co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is already open; skip for now.
            co_return;
        }
        if (answer != ContentDialogResult::Primary || !m_core)
        {
            co_return;
        }
        // Core validates the folder name and reports any error via the snapshot.
        if (isNew)
        {
            m_core->CreateFolder(name.Text());
        }
        else
        {
            m_core->RenameFolder(current, name.Text());
        }
    }

    void VaultPage::OnCopyLink(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Ask the core which field holds the Send link, then copy it via the normal flow.
        if (m_core)
        {
            auto field = nw_snapshot_detail_command_field(m_core->Take().get(), NW_COMMAND_COPY_SEND_LINK);
            if (field < m_fields.size())
            {
                Want(NW_WANTED_COPY_FIELD, field);
            }
        }
    }

    // Per-host SSH setup card: saves the public key file and copies the matching
    // `~/.ssh/config` snippet (`IdentityFile` + `IdentitiesOnly yes`) so `ssh` offers
    // only this key instead of trying every key in the agent.
    void VaultPage::AddSshSetup()
    {
        auto rows = AddCard(nw::Word(L"GroupSsh"));
        StackPanel body;
        body.Padding(Thickness{ 16, 12, 16, 16 });
        body.Spacing(12);
        TextBlock explains;
        explains.Text(nw::Word(L"SshSetupExplains"));
        explains.Style(nw::Styled(L"FieldLabel"));
        explains.TextWrapping(TextWrapping::Wrap);
        AutomationProperties::SetAutomationId(explains, L"DetailSshExplains");
        body.Children().Append(explains);

        // Icon + label button helper.
        auto worded = [this](wchar_t const* glyph, hstring const& does, wchar_t const* id, FontIcon& icon)
        {
            icon = FontIcon{};
            icon.Glyph(glyph);
            icon.FontSize(16);
            TextBlock words;
            words.Text(does);
            StackPanel content;
            content.Orientation(Orientation::Horizontal);
            content.Spacing(8);
            content.Children().Append(icon);
            content.Children().Append(words);
            Button button;
            button.Content(content);
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            m_sshButtons.push_back(button);
            return button;
        };
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(8);
        FontIcon saveIcon{ nullptr };
        auto save = worded(L"\uE74E", nw::Word(L"SshSetupSave"), L"DetailSshSave", saveIcon);
        save.Click([this](auto&&, auto&&) { SaveSshPublicKey(); });
        buttons.Children().Append(save);
        auto copy = worded(CopyGlyph, nw::Word(L"SshSetupCopy"), L"DetailSshCopy", m_sshCopyIcon);
        copy.Click([this](auto&&, auto&&) { CopySshConfig(); });
        buttons.Children().Append(copy);
        body.Children().Append(buttons);

        // Collapse when unused so StackPanel spacing isn't reserved for an invisible InfoBar.
        m_sshProblem = InfoBar{};
        m_sshProblem.Severity(InfoBarSeverity::Error);
        m_sshProblem.IsOpen(false);
        m_sshProblem.Visibility(Visibility::Collapsed);
        AutomationProperties::SetAutomationId(m_sshProblem, L"DetailSshProblem");
        body.Children().Append(m_sshProblem);
        rows.Children().Append(body);
    }

    // Saves the SSH public key to a file for use with `IdentityFile`.
    void VaultPage::SaveSshPublicKey()
    {
        if (!m_core || m_itemId.empty())
        {
            return;
        }
        // Core supplies the suggested filename, default folder, and public key text.
        auto fileName = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_FILE_NAME);
        auto publicKey = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_PUBLIC_KEY);
        if (!fileName || !publicKey)
        {
            return;
        }
        auto folder = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_FOLDER).value_or(std::wstring{});
        if (m_sshProblem)
        {
            m_sshProblem.IsOpen(false);
            m_sshProblem.Visibility(Visibility::Collapsed);
        }
        // Defer modal save dialog until after the click handler completes (see SaveAttachment).
        DispatcherQueue().TryEnqueue([weak = get_weak(), name = *fileName, key = *publicKey, folder, itemId = m_itemId]
        {
            auto path = nw::ChooseWhereToSave(name, folder);
            if (!path)
            {
                return;
            }
            auto problem = nw::WriteText(*path, key);
            auto self = weak.get();
            // Display write errors inline if this key item is still selected.
            if (problem && self && self->m_itemId == itemId && self->m_sshProblem)
            {
                self->m_sshProblem.Title(nw::Word(L"SshSetupNotSaved"));
                self->m_sshProblem.Message(*problem);
                self->m_sshProblem.Visibility(Visibility::Visible);
                self->m_sshProblem.IsOpen(true);
            }
        });
    }

    // Copies the per-host `~/.ssh/config` block to the clipboard.
    void VaultPage::CopySshConfig()
    {
        if (!m_core || m_itemId.empty() || m_sshButtons.empty())
        {
            return;
        }
        auto config = m_core->SshHostSetup(m_itemId, NW_SSH_HOST_SETUP_CONFIG);
        if (config && nw::Copy(*config, false, 0))
        {
            ConfirmCopied(m_sshButtons.back(), m_sshCopyIcon);
        }
    }

    void VaultPage::OnRemoveSendPassword(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->RemoveSendPassword();
        }
    }

    void VaultPage::OnEdit(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // Editing exposes item secrets, so gate it through reprompt checks via Want().
        Want(NW_WANTED_EDITOR);
    }

    void VaultPage::OnTypeIntoApp(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // A protected login asks for the master password here first, via Want().
        Want(NW_WANTED_TYPE_INTO_APP);
    }

    void VaultPage::OnFavorite(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            // Toggle the current favorite state from the snapshot.
            auto snapshot = m_core->Take();
            m_core->SetFavorite(!nw_snapshot_detail_favorite(snapshot.get()));
        }
    }

    void VaultPage::OnAttach(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (!m_core)
        {
            return;
        }
        // Defer modal file dialog until after the click handler completes (see SaveAttachment).
        DispatcherQueue().TryEnqueue([weak = get_weak(), itemId = m_itemId]
        {
            auto self = weak.get();
            if (!self || !self->m_core || self->m_itemId != itemId)
            {
                return;
            }
            if (auto path = nw::ChooseFileToOpen())
            {
                // Verify the same item is still selected before attaching.
                if (self->m_core && self->m_itemId == itemId)
                {
                    self->m_core->AttachFile(*path);
                }
            }
        });
    }

    void VaultPage::OnTrash(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        Want(NW_WANTED_TRASH);
    }

    void VaultPage::OnRestore(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->RestoreSelected();
        }
    }

    void VaultPage::OnDelete(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        Want(NW_WANTED_DELETE);
    }

    void VaultPage::AddField(StackPanel const& rows, nw::Snapshot const& snapshot, size_t index)
    {
        auto raw = snapshot.get();
        auto style = [](wchar_t const* name) { return nw::Styled(name); };
        auto named = [index](wchar_t const* part) { return hstring{ L"Field" + std::to_wstring(index) + L"." + part }; };

        FieldRow row;
        row.index = index;
        row.role = nw_snapshot_detail_field_role(raw, index);
        row.kind = nw_snapshot_detail_field_kind(raw, index);
        row.isConcealed = nw_snapshot_detail_field_concealed(raw, index);
        row.plain = nw::Wide(nw_snapshot_detail_field_value(raw, index));

        Grid line;
        line.Padding(Thickness{ 16, 12, 10, 12 });
        line.ColumnSpacing(8);
        EnableRowHover(line);
        line.ColumnDefinitions().Append(ColumnDefinition{});
        ColumnDefinition narrow;
        narrow.Width(GridLengthHelper::Auto());
        line.ColumnDefinitions().Append(narrow);

        // Field label (custom name if set, otherwise localized label for its role).
        StackPanel texts;
        texts.VerticalAlignment(VerticalAlignment::Center);
        texts.Spacing(2);
        TextBlock label;
        auto own = nw::Wide(nw_snapshot_detail_field_label(raw, index));
        label.Text(own.empty() ? nw::Label(row.role) : hstring{ own });
        label.Style(style(L"FieldLabel"));
        AutomationProperties::SetAutomationId(label, named(L"Label"));
        texts.Children().Append(label);
        row.value = TextBlock{};
        // Use large tabular monospace for TOTP codes, monospace when indicated by the core.
        if (row.role == NW_FIELD_ROLE_TOTP)
        {
            row.value.Style(style(L"FieldValueCode"));
            Documents::Typography::SetNumeralAlignment(row.value, FontNumeralAlignment::Tabular);
        }
        else
        {
            row.value.Style(style(nw_snapshot_detail_field_fixed_width(raw, index) ? L"FieldValueFixed" : L"FieldValue"));
        }
        AutomationProperties::SetAutomationId(row.value, named(L"Value"));
        texts.Children().Append(row.value);
        line.Children().Append(texts);

        // Per-field actions specified by the core (TOTP countdown, reveal, copy, open URL).
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(2);
        if (row.role == NW_FIELD_ROLE_TOTP)
        {
            // Countdown progress ring and remaining seconds for TOTP codes.
            row.ring = ProgressRing{};
            row.ring.IsIndeterminate(false);
            row.ring.Width(22);
            row.ring.Height(22);
            row.ring.Minimum(0);
            row.ring.VerticalAlignment(VerticalAlignment::Center);
            row.ring.Margin(Thickness{ 0, 0, 6, 0 });
            row.ring.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(row.ring, named(L"Ring"));
            buttons.Children().Append(row.ring);
            row.time = TextBlock{};
            row.time.Style(style(L"FieldLabel"));
            row.time.VerticalAlignment(VerticalAlignment::Center);
            row.time.Margin(Thickness{ 0, 0, 8, 0 });
            row.time.MinWidth(26);
            AutomationProperties::SetAutomationId(row.time, named(L"Time"));
            buttons.Children().Append(row.time);
        }
        if (row.isConcealed)
        {
            row.revealButton = PictureButton(L"\uE7B3", nw::Word(L"ActionShow"), named(L"Reveal"), style(L"FieldButton"));
            row.revealIcon = row.revealButton.Content().as<FontIcon>();
            row.revealButton.Click([this, index](auto&&, auto&&) { ToggleReveal(index); });
            buttons.Children().Append(row.revealButton);
        }
        if (nw_snapshot_detail_field_copies(raw, index))
        {
            row.copyButton = PictureButton(CopyGlyph, nw::Word(L"ActionCopy"), named(L"Copy"), style(L"FieldButton"));
            row.copyButton.Click([this, index](auto&&, auto&&) { Want(NW_WANTED_COPY_FIELD, index); });
            buttons.Children().Append(row.copyButton);
        }
        if (auto opens = nw::Wide(nw_snapshot_detail_field_opens(raw, index)); !opens.empty())
        {
            auto open = PictureButton(L"\uE8A7", nw::Word(L"ActionOpen"), named(L"Open"), style(L"FieldButton"));
            open.Click([opens](auto&&, auto&&)
            {
                // Launch the URL sanitized/normalized by the core.
                Windows::System::Launcher::LaunchUriAsync(Windows::Foundation::Uri{ opens });
            });
            buttons.Children().Append(open);
        }
        Grid::SetColumn(buttons, 1);
        line.Children().Append(buttons);
        rows.Children().Append(line);

        m_fields.push_back(std::move(row));
        ShowValue(m_fields.back());
    }

    // Renders a field's formatted value, or placeholder dots if concealed and unrevealed.
    void VaultPage::ShowValue(FieldRow& row)
    {
        if (row.role == NW_FIELD_ROLE_TOTP)
        {
            return ShowCode(row);
        }
        if (row.role == NW_FIELD_ROLE_PASSKEY && row.kind == NW_VALUE_KIND_MOMENT)
        {
            // A passkey is shown by when it was made; there is nothing else of it to show.
            row.value.Text(nw::Word(L"DetailCreated", nw::Shown(row.plain, row.kind)));
            return;
        }
        if (!row.isConcealed)
        {
            row.value.Text(nw::Shown(row.plain, row.kind));
            return;
        }
        auto revealed = row.isRevealed ? m_core->Reveal(m_itemId, row.index) : std::nullopt;
        row.isRevealed = revealed.has_value();
        if (revealed)
        {
            // Color-code digits and symbols in revealed secrets for easier reading.
            nw::ShowSecret(row.value, nw::Shown(*revealed, row.kind));
        }
        else
        {
            row.value.Text(hstring{ Concealed });
        }
        auto does = nw::Word(row.isRevealed ? L"ActionHide" : L"ActionShow");
        row.revealIcon.Glyph(row.isRevealed ? L"\uED1A" : L"\uE7B3");
        ToolTipService::SetToolTip(row.revealButton, box_value(does));
        AutomationProperties::SetName(row.revealButton, does);
    }

    // Renders the current TOTP code and countdown. If the core withholds the code
    // (because master password reprompt is required), keep the Reveal button visible.
    void VaultPage::ShowCode(FieldRow& row)
    {
        auto code = m_core->CodeOf(m_itemId);
        row.secondsLeft = code ? code->secondsLeft : 0;
        row.value.Text(code ? hstring{ nw::Core::Grouped(code->text) } : hstring{ ConcealedCode });
        row.time.Text(code ? nw::Word(L"SecondsLeft", std::to_wstring(code->secondsLeft)) : hstring{});
        auto tintUrgent = [](FieldRow& target)
        {
            auto isUrgent = target.secondsLeft > 0 && target.secondsLeft <= 5;
            if (isUrgent)
            {
                if (auto urgent = ThemeBrush(L"SystemFillColorCriticalBrush"))
                {
                    if (target.ring) { target.ring.Foreground(urgent); }
                    if (target.time) { target.time.Foreground(urgent); }
                }
            }
            else
            {
                if (target.ring) { target.ring.ClearValue(Control::ForegroundProperty()); }
                if (target.time)
                {
                    if (auto subtle = ThemeBrush(L"TextFillColorSecondaryBrush"))
                    {
                        target.time.Foreground(subtle);
                    }
                    else
                    {
                        target.time.ClearValue(TextBlock::ForegroundProperty());
                    }
                }
            }
        };
        if (row.ring)
        {
            row.ring.Maximum(code ? (std::max)(code->period, 1u) : 30);
            row.ring.Value(row.secondsLeft);
            row.ring.Visibility(code ? Visibility::Visible : Visibility::Collapsed);
        }
        tintUrgent(row);
        if (row.revealButton)
        {
            row.revealButton.Visibility(code ? Visibility::Collapsed : Visibility::Visible);
        }
        if (code)
        {
            m_clock.Start();
        }
    }

    void VaultPage::OnSecond()
    {
        auto isCounting = false;
        for (auto& row : m_fields)
        {
            if (row.role != NW_FIELD_ROLE_TOTP || row.secondsLeft == 0)
            {
                continue;
            }
            if (--row.secondsLeft == 0)
            {
                // Current TOTP window expired; refresh with the next code.
                ShowCode(row);
            }
            else
            {
                row.time.Text(nw::Word(L"SecondsLeft", std::to_wstring(row.secondsLeft)));
                if (row.ring)
                {
                    row.ring.Value(row.secondsLeft);
                }
                if (row.secondsLeft <= 5)
                {
                    if (auto urgent = ThemeBrush(L"SystemFillColorCriticalBrush"))
                    {
                        if (row.ring) { row.ring.Foreground(urgent); }
                        if (row.time) { row.time.Foreground(urgent); }
                    }
                }
            }
            isCounting = isCounting || row.secondsLeft > 0;
        }
        if (!isCounting)
        {
            m_clock.Stop();
        }
    }

    void VaultPage::ToggleReveal(size_t field)
    {
        if (field >= m_fields.size())
        {
            return;
        }
        if (m_fields[field].isRevealed)
        {
            m_fields[field].isRevealed = false;
            return ShowValue(m_fields[field]);
        }
        Want(NW_WANTED_SHOW_FIELD, field);
    }

    // Reveals a field by its index (which remains valid across detail redraws after reprompt).
    void VaultPage::ShowField(size_t field)
    {
        if (field < m_fields.size())
        {
            m_fields[field].isRevealed = true;
            ShowValue(m_fields[field]);
        }
    }

    void VaultPage::CopyField(size_t field)
    {
        if (field >= m_fields.size())
        {
            return;
        }
        auto& row = m_fields[field];
        // Fetch concealed values and ungrouped TOTP codes from the core on demand.
        auto value = row.isConcealed ? m_core->Reveal(m_itemId, row.index) : std::optional<std::wstring>{ row.plain };
        // Mark concealed values as sensitive on the clipboard so Windows excludes them from history.
        if (value && nw::Copy(*value, row.isConcealed, m_core->ClearClipboardSeconds()))
        {
            ConfirmCopied(row.copyButton);
        }
    }

    void VaultPage::ConfirmCopied(Button const& button, FontIcon const& besideWords)
    {
        EndConfirmation();
        if (!button)
        {
            return;
        }
        m_copied = button;
        m_copiedBesideWords = besideWords;
        if (besideWords)
        {
            besideWords.Glyph(CopiedGlyph);
            if (auto ok = ThemeBrush(L"SystemFillColorSuccessBrush"))
            {
                besideWords.Foreground(ok);
            }
        }
        else
        {
            auto does = nw::Word(L"ActionCopied");
            auto icon = button.Content().as<FontIcon>();
            icon.Glyph(CopiedGlyph);
            if (auto ok = ThemeBrush(L"SystemFillColorSuccessBrush"))
            {
                icon.Foreground(ok);
            }
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
        }
        m_confirming.Start();
    }

    void VaultPage::EndConfirmation()
    {
        m_confirming.Stop();
        auto besideWords = std::exchange(m_copiedBesideWords, nullptr);
        if (auto button = std::exchange(m_copied, nullptr))
        {
            if (besideWords)
            {
                besideWords.Glyph(CopyGlyph);
                besideWords.ClearValue(IconElement::ForegroundProperty());
                return;
            }
            auto does = nw::Word(L"ActionCopy");
            auto icon = button.Content().as<FontIcon>();
            icon.Glyph(CopyGlyph);
            icon.ClearValue(IconElement::ForegroundProperty());
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
        }
    }

    // Master password reprompt flow

    void VaultPage::Want(NwWanted wanted, size_t index)
    {
        if (!m_itemId.empty() && m_core->ReadyFor(wanted, index))
        {
            Perform(wanted, index);
        }
    }

    void VaultPage::Perform(NwWanted wanted, size_t index)
    {
        switch (wanted)
        {
        case NW_WANTED_SHOW_FIELD:
            ShowField(index);
            break;
        case NW_WANTED_COPY_FIELD:
            CopyField(index);
            break;
        case NW_WANTED_SHOW_PAST_PASSWORD:
            ShowPast(index);
            break;
        case NW_WANTED_COPY_PAST_PASSWORD:
            CopyPast(index);
            break;
        case NW_WANTED_SAVE_ATTACHMENT:
            SaveAttachment(index);
            break;
        case NW_WANTED_REMOVE_ATTACHMENT:
            // Core prompts for confirmation before removing the attachment.
            m_core->RemoveAttachment(index);
            break;
        case NW_WANTED_TRASH:
            m_core->TrashSelected();
            break;
        case NW_WANTED_DELETE:
            // Core prompts for confirmation before permanently deleting the item.
            m_core->DeleteSelected();
            break;
        case NW_WANTED_EDITOR:
            m_core->EditSelected();
            break;
        case NW_WANTED_TYPE_INTO_APP:
            // The app follows the request from here, going back to the window that was in
            // front before (see App::FollowTyping).
            m_core->TypeSelected();
            break;
        }
    }

    // Synchronizes the master-password reprompt dialog with core state and runs any
    // granted actions once verified.
    void VaultPage::FollowPasswordAsk(nw::Snapshot const& snapshot)
    {
        auto raw = snapshot.get();
        auto ask = nw_snapshot_password_ask(raw);
        if (ask == NW_PASSWORD_ASK_NONE)
        {
            // Prompt resolved, canceled, or item deselected; close any lingering dialog.
            if (m_question)
            {
                std::exchange(m_question, nullptr).Hide();
            }
            while (auto granted = m_core->TakeGranted())
            {
                Perform(granted->wanted, granted->index);
            }
            return;
        }
        if (ask == NW_PASSWORD_ASK_CHECKING || m_question)
        {
            return;
        }
        AskForPassword(nw::Wide(nw_snapshot_password_ask_item(raw)), ask == NW_PASSWORD_ASK_WRONG);
    }

    winrt::fire_and_forget VaultPage::AskForPassword(std::wstring itemName, bool wasWrong)
    {
        auto alive = get_strong();

        StackPanel content;
        content.Spacing(12);
        TextBlock says;
        says.Text(nw::Word(L"AskPasswordBody", itemName));
        says.TextWrapping(TextWrapping::Wrap);
        content.Children().Append(says);
        PasswordBox password;
        AutomationProperties::SetAutomationId(password, L"AskPassword");
        AutomationProperties::SetName(password, nw::Word(L"AskPasswordTitle"));
        content.Children().Append(password);
        if (wasWrong)
        {
            InfoBar wrong;
            wrong.Severity(InfoBarSeverity::Error);
            wrong.IsClosable(false);
            wrong.Title(nw::Word(L"AskPasswordWrong"));
            wrong.IsOpen(true);
            AutomationProperties::SetAutomationId(wrong, L"AskPasswordWrong");
            content.Children().Append(wrong);
        }

        ContentDialog question;
        question.XamlRoot(XamlRoot());
        question.Title(box_value(nw::Word(L"AskPasswordTitle")));
        question.Content(content);
        question.PrimaryButtonText(nw::Word(L"AskPasswordConfirm"));
        question.CloseButtonText(nw::Word(L"Cancel"));
        question.DefaultButton(ContentDialogButton::Primary);
        // Forward the response in Closing (not after ShowAsync) so it cannot race with a
        // subsequent prompt, and ignore programmatic hides cleared by FollowPasswordAsk.
        question.Closing([this, password](ContentDialog const& sender, ContentDialogClosingEventArgs const& args)
        {
            if (m_question != sender || !m_core)
            {
                return;
            }
            m_question = nullptr;
            if (args.Result() == ContentDialogResult::Primary)
            {
                m_core->ConfirmPassword(password.Password());
            }
            else
            {
                // User canceled the master password prompt.
                m_core->DeclinePassword();
            }
        });

        m_question = question;
        try
        {
            co_await question.ShowAsync();
        }
        catch (winrt::hresult_error const&)
        {
            // Another ContentDialog is already open or closing; retry shortly.
            if (m_question == question)
            {
                m_question = nullptr;
            }
            if (m_askAgain)
            {
                m_askAgain.Start();
            }
            co_return;
        }
        // Dialog finished closing; check whether the core needs another prompt (e.g. wrong password).
        if (m_core)
        {
            FollowPasswordAsk(m_core->Take());
        }
    }
}
