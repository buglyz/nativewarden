#include "pch.h"
#include "ItemEditor.xaml.h"
#if __has_include("ItemEditor.g.cpp")
#include "ItemEditor.g.cpp"
#endif

#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Automation.Peers.h>

#include "Desktop.h"
#include "GeneratorOptions.xaml.h"
#include "ScreenArea.h"
#include "Words.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Automation;
using namespace Microsoft::UI::Xaml::Controls;

namespace winrt::NativeWarden::implementation
{
    namespace
    {
        // Glyphs for inline field action buttons.
        constexpr wchar_t ShowGlyph[] = L"";
        constexpr wchar_t RemoveGlyph[] = L"";
        constexpr wchar_t ScanGlyph[] = L"\uED14";

        // Monospace font for passwords, keys, and other character-exact values.
        Media::FontFamily FixedWidth()
        {
            return Media::FontFamily{ L"Cascadia Mono, Consolas" };
        }

        hstring Named(size_t index, wchar_t const* part = nullptr)
        {
            std::wstring name = L"Field" + std::to_wstring(index);
            if (part)
            {
                name += L".";
                name += part;
            }
            return hstring{ name };
        }

        // Creates a proportional-font header for a monospace input box and sets its
        // accessible name.
        Windows::Foundation::IInspectable HeadingOver(Control const& box, hstring const& text)
        {
            TextBlock heading;
            heading.Text(text);
            heading.FontFamily(Media::FontFamily{ L"XamlAutoFontFamily" });
            AutomationProperties::SetName(box, text);
            return heading;
        }

        // Caption label for controls that do not have a built-in Header property.
        TextBlock Caption(hstring const& text)
        {
            TextBlock caption;
            caption.Text(text);
            caption.Style(nw::Styled(L"FieldLabel"));
            return caption;
        }

        // Creates a single-line or multiline TextBox.
        TextBox TextField(hstring const& header, std::wstring const& value, bool isFixedWidth, bool hasLines)
        {
            TextBox box;
            if (!header.empty())
            {
                box.Header(isFixedWidth ? HeadingOver(box, header) : box_value(header));
            }
            box.IsSpellCheckEnabled(false);
            if (isFixedWidth)
            {
                box.FontFamily(FixedWidth());
            }
            if (hasLines)
            {
                box.AcceptsReturn(true);
                box.TextWrapping(TextWrapping::Wrap);
                box.MinHeight(96);
                box.MaxHeight(260);
                ScrollViewer::SetVerticalScrollBarVisibility(box, ScrollBarVisibility::Auto);
            }
            // Only after AcceptsReturn: a single-line box keeps just the first line of the text
            // it is given.
            box.Text(value);
            return box;
        }

        // A TextBox's text with each line ending in a line feed, as Bitwarden's apps write
        // them. A multiline TextBox ends its lines with a carriage return, even the ones it
        // was given as line feeds.
        std::wstring LinesOf(TextBox const& box)
        {
            std::wstring lines{ box.Text() };
            for (size_t at = 0; at < lines.size(); ++at)
            {
                if (lines[at] == L'\r')
                {
                    if (at + 1 < lines.size() && lines[at + 1] == L'\n')
                    {
                        lines.erase(at, 1);
                    }
                    else
                    {
                        lines[at] = L'\n';
                    }
                }
            }
            return lines;
        }

        // Icon-only ToggleButton with tooltip and accessible name.
        Primitives::ToggleButton PictureToggle(wchar_t const* glyph, hstring const& does, hstring const& id)
        {
            FontIcon icon;
            icon.Glyph(glyph);
            icon.FontSize(16);
            Primitives::ToggleButton button;
            button.Content(icon);
            button.Padding(Thickness{ 8, 8, 8, 8 });
            button.VerticalAlignment(VerticalAlignment::Bottom);
            ToolTipService::SetToolTip(button, box_value(does));
            AutomationProperties::SetName(button, does);
            AutomationProperties::SetAutomationId(button, id);
            return button;
        }
    }

    ItemEditor::~ItemEditor()
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
        }
    }

    void ItemEditor::OnLoaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        m_core = nw::Shared();
        if (!m_core)
        {
            return;
        }
        m_following = m_core->Follow([this] { Update(); });
        Update();
    }

    void ItemEditor::OnUnloaded(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Unfollow(m_following);
            m_core = nullptr;
        }
        // Clear controls so secrets do not linger in the visual tree.
        Form().Children().Clear();
        m_firsts.clear();
        m_name = nullptr;
        m_hasBuilt = false;
        m_isScanning = false;
        // A selection of an area to scan would otherwise wait over the screen for a draft
        // that is gone.
        nw::StopScanningScreen();
    }

    void ItemEditor::OnSave(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        if (m_core)
        {
            m_core->Save();
        }
    }

    void ItemEditor::OnCancel(Windows::Foundation::IInspectable const&, RoutedEventArgs const&)
    {
        // The core prompts for confirmation if there are unsaved changes; MainWindow shows it.
        if (m_core)
        {
            m_core->CancelEdit();
        }
    }

    void ItemEditor::Update()
    {
        auto snapshot = m_core->Take();
        auto raw = snapshot.get();
        auto editing = nw_snapshot_editing(raw);
        if (editing == NW_EDITING_NONE)
        {
            if (m_hasBuilt)
            {
                // Editor closed: clear controls so secrets do not linger in the visual tree.
                Form().Children().Clear();
                m_firsts.clear();
                m_name = nullptr;
                m_hasBuilt = false;
            }
            // A scan that was awaited, or an area still being selected for one, was for
            // the draft that has gone.
            m_isScanning = false;
            nw::StopScanningScreen();
            m_editing = editing;
            return;
        }
        // A scan that found no key says so as a problem and rebuilds nothing, so there is
        // no scanned key to show.
        if (snapshot.Problem() != NW_PROBLEM_NONE)
        {
            m_isScanning = false;
        }
        // Only rebuild when the draft revision changes (opening, adding/removing a field,
        // or a core-driven value update such as password generation or a scan), never
        // while typing.
        auto revision = nw_snapshot_draft_revision(raw);
        if (!m_hasBuilt || revision != m_revision || editing != m_editing)
        {
            auto isAnother = !m_hasBuilt || editing != m_editing;
            m_revision = revision;
            m_editing = editing;
            Rebuild(editing);
            if (isAnother)
            {
                Scroll().ChangeView(nullptr, 0.0, nullptr, true);
            }
        }
        // Save eligibility is decided by the core; disable inputs while saving.
        auto isSaving = snapshot.Activity() == NW_ACTIVITY_SAVING;
        Save().IsEnabled(snapshot.Can(NW_COMMAND_SAVE));
        Cancel().IsEnabled(!isSaving);
        Scroll().IsEnabled(!isSaving);
    }

    void ItemEditor::Rebuild(NwEditing editing)
    {
        auto taken = m_core->TakeDraft();
        if (!taken)
        {
            return;
        }
        auto draft = taken->get();

        m_isBuilding = true;
        Form().Children().Clear();
        m_firsts.clear();

        // Header with item type icon tile and title.
        auto kind = nw_draft_kind(draft);
        StackPanel headingRow;
        headingRow.Orientation(Orientation::Horizontal);
        headingRow.Spacing(14);
        headingRow.Margin(Thickness{ 0, 0, 0, 12 });
        Border kindTile;
        kindTile.Width(40);
        kindTile.Height(40);
        kindTile.CornerRadius(winrt::Microsoft::UI::Xaml::CornerRadius{ 8, 8, 8, 8 });
        kindTile.Background(nw::Tile(kind));
        kindTile.VerticalAlignment(VerticalAlignment::Center);
        FontIcon kindGlyph;
        kindGlyph.Glyph(nw::Glyph(kind));
        kindGlyph.FontSize(18);
        kindGlyph.Foreground(Media::SolidColorBrush{ Windows::UI::Color{ 255, 255, 255, 255 } });
        kindTile.Child(kindGlyph);
        headingRow.Children().Append(kindTile);

        TextBlock title;
        title.Text(nw::EditorTitle(kind, editing == NW_EDITING_NEW_ITEM));
        title.Style(nw::Styled(L"TitleTextBlockStyle"));
        title.VerticalAlignment(VerticalAlignment::Center);
        AutomationProperties::SetAutomationId(title, L"EditorTitle");
        headingRow.Children().Append(title);
        Form().Children().Append(headingRow);

        auto name = TextField(nw::Word(L"EditorName"), nw::Wide(nw_draft_name(draft)), false, false);
        AutomationProperties::SetAutomationId(name, L"EditorName");
        // Forward edits immediately so saving or other actions always see the latest text.
        name.TextChanging([this](TextBox const& sender, auto&&)
        {
            if (m_core)
            {
                m_core->SetDraftName(sender.Text());
            }
        });
        Form().Children().Append(name);
        m_name = name;

        // Render field groups in the order and structure specified by the core.
        auto groups = nw_draft_group_count(draft);
        for (size_t group = 0; group < groups; ++group)
        {
            auto fields = nw_draft_group_field_count(draft, group);
            auto adds = nw_draft_group_add_count(draft, group);
            if (fields == 0 && adds == 0)
            {
                continue;
            }
            if (auto heading = nw::Title(nw_draft_group(draft, group)); !heading.empty())
            {
                TextBlock over;
                over.Text(heading);
                over.Style(nw::Styled(L"GroupHeading"));
                Form().Children().Append(over);
            }
            StackPanel rows;
            Border card;
            card.Style(nw::Styled(L"FieldCard"));
            card.Child(rows);
            Form().Children().Append(card);
            for (size_t at = 0; at < fields; ++at)
            {
                if (at > 0)
                {
                    Border divider;
                    divider.Style(nw::Styled(L"FieldDivider"));
                    rows.Children().Append(divider);
                }
                AddField(rows, draft, nw_draft_group_field(draft, group, at));
            }
            if (adds > 0)
            {
                if (fields > 0)
                {
                    Border divider;
                    divider.Style(nw::Styled(L"FieldDivider"));
                    rows.Children().Append(divider);
                }
                StackPanel more;
                more.Orientation(Orientation::Horizontal);
                more.Spacing(4);
                more.Padding(Thickness{ 8, 6, 8, 6 });
                for (size_t at = 0; at < adds; ++at)
                {
                    auto role = nw_draft_group_add(draft, group, at);
                    auto addText = nw::AddLabel(role);
                    StackPanel addContent;
                    addContent.Orientation(Orientation::Horizontal);
                    addContent.Spacing(6);
                    FontIcon plus;
                    plus.Glyph(L"\uE710");
                    plus.FontSize(12);
                    plus.VerticalAlignment(VerticalAlignment::Center);
                    addContent.Children().Append(plus);
                    TextBlock addLabel;
                    addLabel.Text(addText);
                    addLabel.VerticalAlignment(VerticalAlignment::Center);
                    addContent.Children().Append(addLabel);
                    HyperlinkButton add;
                    add.Content(addContent);
                    AutomationProperties::SetName(add, addText);
                    AutomationProperties::SetAutomationId(add, hstring{ L"Add" + std::wstring{ nw::Tag(role) } });
                    add.Click([this, role](auto&&, auto&&)
                    {
                        if (m_core)
                        {
                            m_added = role;
                            m_core->AddDraftField(role);
                        }
                    });
                    more.Children().Append(add);
                }
                rows.Children().Append(more);
            }
        }

        AddOptions(draft);

        m_isBuilding = false;
        m_hasBuilt = true;

        // Focus the newly added field, or the name field when creating a new item.
        Control first{ nullptr };
        if (auto added = std::exchange(m_added, std::nullopt))
        {
            for (auto found = m_firsts.rbegin(); found != m_firsts.rend(); ++found)
            {
                if (found->first == *added)
                {
                    first = found->second;
                    break;
                }
            }
        }
        else if (editing == NW_EDITING_NEW_ITEM)
        {
            first = m_name;
        }
        if (first)
        {
            DispatcherQueue().TryEnqueue([first] { first.Focus(FocusState::Programmatic); });
        }
    }

    // Flyout containing the shared GeneratorOptions control so users can adjust password
    // generation settings right next to the Generate button.
    Flyout ItemEditor::GeneratorChoices()
    {
        StackPanel rows;
        rows.MinWidth(280);
        TextBlock heading;
        heading.Text(nw::Word(L"EditorGeneratorOptions"));
        heading.Style(nw::Styled(L"BodyStrongTextBlockStyle"));
        heading.Margin(Thickness{ 0, 0, 0, 12 });
        rows.Children().Append(heading);
        rows.Children().Append(make<GeneratorOptions>());
        Flyout choices;
        choices.Placement(Primitives::FlyoutPlacementMode::BottomEdgeAlignedRight);
        choices.Content(rows);
        return choices;
    }

    void ItemEditor::ScanKey()
    {
        if (!m_core)
        {
            return;
        }
        // Selecting an area of the screen and capturing it is this shell's part; what is in
        // the picture is for the core to say, as a new draft or as a problem.
        nw::ScanAreaOfScreen(nw::Word(L"EditorScanHint"), [weak = get_weak(), revision = m_revision](std::optional<nw::ScreenPicture> picture)
        {
            // The picture was taken for the draft as it was; a draft that has been closed
            // or rebuilt since is not the one it is for, as the core would also say.
            auto self = weak.get();
            if (!self || !self->m_core || !self->m_hasBuilt || self->m_revision != revision)
            {
                return;
            }
            self->m_isScanning = true;
            self->m_core->ScanDraftKey(picture ? &*picture : nullptr);
        });
    }

    void ItemEditor::AddField(StackPanel const& rows, NwDraft const* draft, size_t index)
    {
        auto role = nw_draft_field_role(draft, index);
        auto label = nw::EditingLabel(role);
        auto value = nw::Wide(nw_draft_field_value(draft, index));
        auto isFixedWidth = nw_draft_field_fixed_width(draft, index);

        Grid line;
        line.Padding(Thickness{ 16, 12, 16, 12 });
        line.ColumnDefinitions().Append(ColumnDefinition{});

        StackPanel inputs;
        inputs.Spacing(8);
        StackPanel buttons;
        buttons.Orientation(Orientation::Horizontal);
        buttons.Spacing(4);
        buttons.VerticalAlignment(VerticalAlignment::Bottom);
        Control first{ nullptr };
        // The toggle that shows a single-line secret in the open, where the field has one.
        Primitives::ToggleButton shows{ nullptr };

        // Custom fields have an editable name alongside their value.
        if (nw_draft_field_named(draft, index))
        {
            auto name = TextField(nw::Word(L"EditorFieldName"), nw::Wide(nw_draft_field_label(draft, index)), false, false);
            AutomationProperties::SetAutomationId(name, Named(index, L"Name"));
            name.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftLabel(index, sender.Text());
                }
            });
            inputs.Children().Append(name);
            first = name;
        }

        // Use the control type specified by the core rather than inferring it from role.
        switch (nw_draft_field_control(draft, index))
        {
        case NW_CONTROL_TEXT:
        case NW_CONTROL_LINES:
        {
            auto box = TextField(label, value, isFixedWidth, nw_draft_field_control(draft, index) == NW_CONTROL_LINES);
            AutomationProperties::SetAutomationId(box, Named(index));
            box.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, LinesOf(sender));
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_SECRET:
        {
            PasswordBox box;
            box.Header(isFixedWidth ? HeadingOver(box, label) : box_value(label));
            box.Password(value);
            box.PasswordRevealMode(PasswordRevealMode::Hidden);
            if (isFixedWidth)
            {
                box.FontFamily(FixedWidth());
            }
            AutomationProperties::SetAutomationId(box, Named(index));
            box.PasswordChanging([this, index](PasswordBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, sender.Password());
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }

            auto reveal = PictureToggle(ShowGlyph, nw::Word(L"ActionShow"), Named(index, L"Reveal"));
            reveal.Checked([box](auto&&, auto&&) { box.PasswordRevealMode(PasswordRevealMode::Visible); });
            reveal.Unchecked([box](auto&&, auto&&) { box.PasswordRevealMode(PasswordRevealMode::Hidden); });
            buttons.Children().Append(reveal);
            shows = reveal;
            break;
        }
        case NW_CONTROL_SECRET_LINES:
        {
            // Concealed until toggled visible, at which point the multiline box can be edited.
            inputs.Children().Append(Caption(label));
            auto box = TextField({}, value, true, true);
            box.Visibility(Visibility::Collapsed);
            AutomationProperties::SetAutomationId(box, Named(index));
            AutomationProperties::SetName(box, label);
            box.TextChanging([this, index](TextBox const& sender, auto&&)
            {
                if (m_core)
                {
                    m_core->SetDraftValue(index, LinesOf(sender));
                }
            });
            auto hidden = Caption(nw::Word(L"EditorHidden"));
            hidden.TextWrapping(TextWrapping::Wrap);
            inputs.Children().Append(hidden);
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }

            auto reveal = PictureToggle(ShowGlyph, nw::Word(L"ActionShow"), Named(index, L"Reveal"));
            reveal.VerticalAlignment(VerticalAlignment::Top);
            reveal.Checked([box, hidden](auto&&, auto&&)
            {
                hidden.Visibility(Visibility::Collapsed);
                box.Visibility(Visibility::Visible);
            });
            reveal.Unchecked([box, hidden](auto&&, auto&&)
            {
                box.Visibility(Visibility::Collapsed);
                hidden.Visibility(Visibility::Visible);
            });
            buttons.VerticalAlignment(VerticalAlignment::Top);
            buttons.Children().Append(reveal);
            break;
        }
        case NW_CONTROL_CHOICE:
        {
            // Dropdown of core-provided choices, with an optional empty choice if not required.
            ComboBox box;
            box.Header(box_value(label));
            box.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto values = std::make_shared<std::vector<std::wstring>>();
            if (!nw_draft_field_required(draft, index))
            {
                box.Items().Append(box_value(nw::NoChoiceLabel(role)));
                values->push_back({});
            }
            auto choices = nw_draft_field_choice_count(draft, index);
            for (size_t choice = 0; choice < choices; ++choice)
            {
                auto offered = nw::Wide(nw_draft_field_choice(draft, index, choice));
                box.Items().Append(box_value(nw::ChoiceLabel(role, offered)));
                values->push_back(offered);
            }
            for (size_t at = 0; at < values->size(); ++at)
            {
                if ((*values)[at] == value)
                {
                    box.SelectedIndex(static_cast<int32_t>(at));
                    break;
                }
            }
            AutomationProperties::SetAutomationId(box, Named(index));
            box.SelectionChanged([this, index, values](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < values->size())
                {
                    m_core->SetDraftValue(index, (*values)[at]);
                }
            });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_YES_OR_NO:
        {
            CheckBox box;
            box.Content(box_value(label));
            box.IsChecked(value == L"true");
            AutomationProperties::SetAutomationId(box, Named(index));
            auto said = [this, index](bool yes)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetDraftValue(index, yes ? L"true" : L"false");
                }
            };
            box.Checked([said](auto&&, auto&&) { said(true); });
            box.Unchecked([said](auto&&, auto&&) { said(false); });
            inputs.Children().Append(box);
            if (!first)
            {
                first = box;
            }
            break;
        }
        case NW_CONTROL_FILE:
        {
            // Local file picker; the field value stores the selected file path.
            inputs.Children().Append(Caption(label));
            TextBlock chosen;
            chosen.Text(value.empty() ? nw::Word(L"EditorNoFile") : hstring{ value });
            chosen.TextWrapping(TextWrapping::Wrap);
            AutomationProperties::SetAutomationId(chosen, Named(index));
            inputs.Children().Append(chosen);
            Button choose;
            choose.Content(box_value(nw::Word(L"EditorChooseFile")));
            AutomationProperties::SetAutomationId(choose, Named(index, L"Choose"));
            choose.Click([weak = get_weak(), index, chosen](auto&&, auto&&)
            {
                // Defer opening the modal dialog until after the button click finishes.
                auto self = weak.get();
                if (!self)
                {
                    return;
                }
                self->DispatcherQueue().TryEnqueue([weak, index, chosen]
                {
                    auto self = weak.get();
                    if (!self || !self->m_core)
                    {
                        return;
                    }
                    if (auto path = nw::ChooseFileToOpen())
                    {
                        chosen.Text(*path);
                        self->m_core->SetDraftValue(index, *path);
                    }
                });
            });
            buttons.Children().Append(choose);
            if (!first)
            {
                first = choose;
            }
            break;
        }
        case NW_CONTROL_SHOWN:
        {
            // Read-only derived field.
            inputs.Children().Append(Caption(label));
            TextBlock shown;
            shown.Text(value);
            shown.Style(nw::Styled(isFixedWidth ? L"FieldValueFixed" : L"FieldValue"));
            AutomationProperties::SetAutomationId(shown, Named(index));
            inputs.Children().Append(shown);
            break;
        }
        }

        // Optional field modifiers and actions specified by the core (conceal toggle,
        // URI match detection, generator button, remove button).
        if (nw_draft_field_conceals(draft, index))
        {
            CheckBox conceal;
            conceal.Content(box_value(nw::Word(L"EditorConceal")));
            conceal.IsChecked(nw_draft_field_concealed(draft, index));
            AutomationProperties::SetAutomationId(conceal, Named(index, L"Conceal"));
            auto said = [this, index](bool conceals)
            {
                if (!m_isBuilding && m_core)
                {
                    m_core->SetDraftConcealed(index, conceals);
                }
            };
            conceal.Checked([said](auto&&, auto&&) { said(true); });
            conceal.Unchecked([said](auto&&, auto&&) { said(false); });
            inputs.Children().Append(conceal);
        }
        if (nw_draft_field_chooses_matching(draft, index))
        {
            ComboBox matching;
            matching.Header(box_value(nw::Word(L"EditorMatching")));
            matching.MinWidth(150);
            // All URI match modes in NwUriMatch enum order.
            for (auto way : { NW_URI_MATCH_DEFAULT, NW_URI_MATCH_DOMAIN, NW_URI_MATCH_HOST, NW_URI_MATCH_STARTS_WITH,
                              NW_URI_MATCH_EXACT, NW_URI_MATCH_REGULAR_EXPRESSION, NW_URI_MATCH_NEVER })
            {
                matching.Items().Append(box_value(nw::Name(way)));
            }
            matching.SelectedIndex(static_cast<int32_t>(nw_draft_field_matching(draft, index)));
            AutomationProperties::SetAutomationId(matching, Named(index, L"Matching"));
            matching.SelectionChanged([this, index](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0)
                {
                    m_core->SetDraftMatching(index, static_cast<NwUriMatch>(at));
                }
            });
            buttons.Children().Append(matching);
        }
        switch (nw_draft_field_makes(draft, index))
        {
        case NW_MAKES_PASSWORD:
        {
            // SplitButton: primary click generates a password; dropdown opens the shared
            // password generator options flyout.
            SplitButton generate;
            generate.Content(box_value(nw::Word(L"EditorGenerate")));
            generate.VerticalAlignment(VerticalAlignment::Bottom);
            AutomationProperties::SetAutomationId(generate, Named(index, L"Generate"));
            ToolTipService::SetToolTip(generate, box_value(nw::Word(L"EditorGeneratorOptionsTip")));
            generate.Click([this](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->GenerateDraftPassword();
                }
            });
            generate.Flyout(GeneratorChoices());
            buttons.Children().Append(generate);
            break;
        }
        case NW_MAKES_SSH_KEY:
        {
            Button generate;
            generate.Content(box_value(nw::Word(L"EditorGenerateKey")));
            AutomationProperties::SetAutomationId(generate, Named(index, L"Generate"));
            generate.Click([this](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->GenerateDraftSshKey();
                }
            });
            buttons.Children().Append(generate);
            break;
        }
        case NW_MAKES_NOTHING:
            break;
        }
        if (nw_draft_field_scans(draft, index))
        {
            FontIcon icon;
            icon.Glyph(ScanGlyph);
            icon.FontSize(16);
            Button scan;
            scan.Content(icon);
            scan.Padding(Thickness{ 8, 8, 8, 8 });
            scan.VerticalAlignment(VerticalAlignment::Bottom);
            auto does = nw::Word(L"EditorScan");
            ToolTipService::SetToolTip(scan, box_value(does));
            AutomationProperties::SetName(scan, does);
            AutomationProperties::SetAutomationId(scan, Named(index, L"Scan"));
            scan.Click([this](auto&&, auto&&) { ScanKey(); });
            buttons.Children().Append(scan);
            // A key that was just scanned is shown in the open: it names the website and
            // account it is for, which is how to tell that the right code was read.
            if (std::exchange(m_isScanning, false))
            {
                if (shows)
                {
                    shows.IsChecked(true);
                }
                if (auto peer = Peers::FrameworkElementAutomationPeer::CreatePeerForElement(Save()))
                {
                    peer.RaiseNotificationEvent(
                        Peers::AutomationNotificationKind::ActionCompleted,
                        Peers::AutomationNotificationProcessing::ImportantMostRecent,
                        nw::Word(L"EditorScanned"), L"EditorScanned");
                }
            }
        }
        if (nw_draft_field_can_remove(draft, index))
        {
            FontIcon icon;
            icon.Glyph(RemoveGlyph);
            icon.FontSize(16);
            Button remove;
            remove.Content(icon);
            remove.Padding(Thickness{ 8, 8, 8, 8 });
            remove.VerticalAlignment(VerticalAlignment::Bottom);
            auto does = nw::Word(L"ActionRemove");
            ToolTipService::SetToolTip(remove, box_value(does));
            AutomationProperties::SetName(remove, does);
            AutomationProperties::SetAutomationId(remove, Named(index, L"Remove"));
            remove.Click([this, index](auto&&, auto&&)
            {
                if (m_core)
                {
                    m_core->RemoveDraftField(index);
                }
            });
            buttons.Children().Append(remove);
        }

        line.Children().Append(inputs);
        if (buttons.Children().Size() > 0)
        {
            line.ColumnSpacing(8);
            ColumnDefinition narrow;
            narrow.Width(GridLengthHelper::Auto());
            line.ColumnDefinitions().Append(narrow);
            Grid::SetColumn(buttons, 1);
            line.Children().Append(buttons);
        }
        rows.Children().Append(line);
        if (first)
        {
            m_firsts.emplace_back(role, first);
        }
    }

    // Item-level options supported by this draft type (for example, Sends do not have
    // folders or master password reprompt).
    void ItemEditor::AddOptions(NwDraft const* draft)
    {
        StackPanel rows;
        rows.Spacing(12);
        rows.Padding(Thickness{ 16, 12, 16, 12 });

        if (nw_draft_has(draft, NW_DRAFT_PART_FOLDER))
        {
            ComboBox folder;
            folder.Header(box_value(nw::Word(L"EditorFolder")));
            folder.HorizontalAlignment(HorizontalAlignment::Stretch);
            auto names = std::make_shared<std::vector<std::optional<std::wstring>>>();
            folder.Items().Append(box_value(nw::Word(L"EditorNoFolder")));
            names->push_back(std::nullopt);
            auto count = nw_draft_folder_count(draft);
            for (size_t at = 0; at < count; ++at)
            {
                auto name = nw::Wide(nw_draft_folder_name(draft, at));
                folder.Items().Append(box_value(hstring{ name }));
                names->push_back(name);
            }
            auto in = nw::Wide(nw_draft_folder(draft));
            int32_t chosen = 0;
            for (size_t at = 1; at < names->size(); ++at)
            {
                if (!in.empty() && *(*names)[at] == in)
                {
                    chosen = static_cast<int32_t>(at);
                }
            }
            folder.SelectedIndex(chosen);
            AutomationProperties::SetAutomationId(folder, L"EditorFolder");
            folder.SelectionChanged([this, names](Windows::Foundation::IInspectable const& sender, auto&&)
            {
                auto at = sender.as<ComboBox>().SelectedIndex();
                if (!m_isBuilding && m_core && at >= 0 && static_cast<size_t>(at) < names->size())
                {
                    m_core->SetDraftFolder((*names)[at]);
                }
            });
            rows.Children().Append(folder);
        }
        auto option = [this, &rows, draft](NwDraftPart part, wchar_t const* word, wchar_t const* id, bool isOn, void (nw::Core::*set)(bool))
        {
            if (!nw_draft_has(draft, part))
            {
                return;
            }
            CheckBox box;
            box.Content(box_value(nw::Word(word)));
            box.IsChecked(isOn);
            AutomationProperties::SetAutomationId(box, id);
            auto said = [this, set](bool yes)
            {
                if (!m_isBuilding && m_core)
                {
                    ((*m_core).*set)(yes);
                }
            };
            box.Checked([said](auto&&, auto&&) { said(true); });
            box.Unchecked([said](auto&&, auto&&) { said(false); });
            rows.Children().Append(box);
        };
        option(NW_DRAFT_PART_FAVORITE, L"EditorFavorite", L"EditorFavorite", nw_draft_favorite(draft), &nw::Core::SetDraftFavorite);
        option(NW_DRAFT_PART_REPROMPT, L"EditorReprompt", L"EditorReprompt", nw_draft_reprompt(draft), &nw::Core::SetDraftReprompt);

        if (rows.Children().Size() > 0)
        {
            Border card;
            card.Style(nw::Styled(L"FieldCard"));
            card.Margin(Thickness{ 0, 8, 0, 0 });
            card.Child(rows);
            Form().Children().Append(card);
        }
    }
}
