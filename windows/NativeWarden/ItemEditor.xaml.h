#pragma once

#include "ItemEditor.g.h"
#include "Core.h"

namespace winrt::NativeWarden::implementation
{
    // Item and Send editor view. The core defines the fields, groups, control types,
    // addable field roles, generators, and save eligibility; this view renders the draft
    // and forwards user edits. It rebuilds the form only when the draft revision changes
    // (never mid-keystroke).
    struct ItemEditor : ItemEditorT<ItemEditor>
    {
        ItemEditor()
        {
            // Xaml objects should not call InitializeComponent during construction.
        }
        ~ItemEditor();

        void OnLoaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnloaded(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSave(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnCancel(Windows::Foundation::IInspectable const&, Microsoft::UI::Xaml::RoutedEventArgs const&);

    private:
        void Update();
        void Rebuild(NwEditing editing);
        // Renders a single draft field row inside a card.
        void AddField(Microsoft::UI::Xaml::Controls::StackPanel const& rows, NwDraft const* draft, size_t index);
        // Renders item-level options (folder, favorite, master password reprompt).
        void AddOptions(NwDraft const* draft);
        // Builds the password generator options flyout attached to the Generate split button.
        Microsoft::UI::Xaml::Controls::Flyout GeneratorChoices();
        // Has the user select the area of the screen that shows a QR code, and the core
        // read an authenticator key from the picture of it.
        void ScanKey();

        std::shared_ptr<nw::Core> m_core;
        uint32_t m_following{ 0 };
        // Guard to ignore programmatic selection changes while building the form.
        bool m_isBuilding{ false };
        bool m_hasBuilt{ false };
        NwEditing m_editing{ NW_EDITING_NONE };
        uint64_t m_revision{ 0 };
        // Field role just added by the user, so we can focus the new control after rebuild.
        std::optional<NwFieldRole> m_added;
        // Whether the core has been given a picture to scan and its answer is awaited. A
        // key it finds is shown in the open once the form is rebuilt with it.
        bool m_isScanning{ false };
        // First focusable control for each field row, keyed by role.
        std::vector<std::pair<NwFieldRole, Microsoft::UI::Xaml::Controls::Control>> m_firsts;
        Microsoft::UI::Xaml::Controls::Control m_name{ nullptr };
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemEditor : ItemEditorT<ItemEditor, implementation::ItemEditor>
    {
    };
}
