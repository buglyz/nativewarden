#pragma once

#include "ItemRow.g.h"

namespace winrt::NativeWarden::implementation
{
    // View model for a single row in the item list, holding core metadata plus either
    // a type glyph or a fetched website favicon.
    struct ItemRow : ItemRowT<ItemRow>
    {
        ItemRow(hstring const& id, hstring const& name, hstring const& secondLine, hstring const& glyph,
                Microsoft::UI::Xaml::Media::Brush const& tile, hstring const& iconHost,
                Microsoft::UI::Xaml::Media::ImageSource const& icon, bool isFavorite)
            : m_id(id), m_name(name), m_secondLine(secondLine), m_glyph(glyph), m_tile(tile), m_iconHost(iconHost), m_icon(icon), m_isFavorite(isFavorite)
        {
        }

        hstring Id() const { return m_id; }
        hstring Name() const { return m_name; }
        hstring SecondLine() const { return m_secondLine; }
        hstring Glyph() const { return m_glyph; }
        // Background tile color based on item type.
        Microsoft::UI::Xaml::Media::Brush Tile() const { return m_tile; }
        hstring IconHost() const { return m_iconHost; }
        Microsoft::UI::Xaml::Media::ImageSource Icon() const { return m_icon; }
        void Icon(Microsoft::UI::Xaml::Media::ImageSource const& icon);
        bool HasIcon() const { return m_icon != nullptr; }
        bool HasNoIcon() const { return m_icon == nullptr; }
        bool IsFavorite() const { return m_isFavorite; }
        hstring ToString() const { return m_name; }

        winrt::event_token PropertyChanged(Microsoft::UI::Xaml::Data::PropertyChangedEventHandler const& handler)
        {
            return m_changed.add(handler);
        }
        void PropertyChanged(winrt::event_token const& token) noexcept { m_changed.remove(token); }

    private:
        hstring m_id;
        hstring m_name;
        hstring m_secondLine;
        hstring m_glyph;
        Microsoft::UI::Xaml::Media::Brush m_tile{ nullptr };
        hstring m_iconHost;
        Microsoft::UI::Xaml::Media::ImageSource m_icon{ nullptr };
        bool m_isFavorite{ false };
        winrt::event<Microsoft::UI::Xaml::Data::PropertyChangedEventHandler> m_changed;
    };
}

namespace winrt::NativeWarden::factory_implementation
{
    struct ItemRow : ItemRowT<ItemRow, implementation::ItemRow>
    {
    };
}
