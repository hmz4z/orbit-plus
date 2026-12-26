#include "orbit/screens.hpp"
#include "orbit/i18n.hpp"
#include <algorithm>
#include <cmath>
#include <string>
#include <string_view>
namespace orbit {
namespace {
// A link has no spaces to wrap at, so a plain paragraph ran off the right edge
// (seen on the PS4, 19 Nov). Break after a /, #, -, ?, & or = when a line is
// full, or between characters when a part is longer than a line.
std::vector<std::string> link_lines(const hui::ui::FontRef &font, const std::string &url, float size, float width)
{
    std::vector<std::string> lines;
    std::string line;
    std::size_t mark = 0; // the line's length up to its last break point
    for (std::size_t i = 0; i < url.size();) {
        std::size_t end = i + 1;
        while (end < url.size() && (static_cast<unsigned char>(url[end]) & 0xc0) == 0x80) ++end;
        const std::string next = url.substr(i, end - i);
        while (!line.empty() && font.measure(line + next, size) > width) {
            const std::size_t cut = mark > 0 && mark < line.size() ? mark : line.size();
            lines.push_back(line.substr(0, cut));
            line.erase(0, cut);
            mark = 0;
        }
        line += next;
        if (next.size() == 1 && std::string_view("/#-?&=").find(next[0]) != std::string_view::npos) mark = line.size();
        i = end;
    }
    if (!line.empty()) lines.push_back(line);
    return lines;
}
}
std::vector<SupportLink> default_support_links() { return {}; }
void SupportView::update(const InputFrame &input, float, Feedback &feedback) {
    const auto &links = ctx_.store.state().support_links;
    selected_ = std::clamp(selected_, 0, std::max(0, static_cast<int>(links.size()) - 1));
    if (input.is_pressed(Action::back)) { open_ = false; feedback.play(hui::audio::Cue::modal_close); }
    else if (input.nav == Direction::up || input.nav == Direction::left || input.nav == Direction::down || input.nav == Direction::right) {
        const int next = selected_ + ((input.nav == Direction::up || input.nav == Direction::left) ? -1 : 1);
        if (next >= 0 && next < static_cast<int>(links.size())) { selected_ = next; error_.clear(); feedback.play(hui::audio::Cue::focus); }
    } else if (input.is_pressed(Action::confirm) && !links.empty()) {
        if (!ctx_.open_support || !ctx_.open_support(links[selected_].url)) error_ = tr("The browser could not be opened.");
        else error_.clear();
    }
}
void SupportView::draw(Frame &frame) const {
    if (!open_) return;
    const auto &links = ctx_.store.state().support_links;
    const auto &type = ctx_.type; auto &list = frame.overlay;
    if (links.empty()) {
        list.rounded_rect({0, 0, 1920, 1080}, 0, ui::color::night0.with_alpha(.98f));
        ui::text(list, type.light, tr("Support Orbit"), 240, 190, 48, ui::color::text);
        ui::text(list, type.medium, tr("Orbit stays free."), 240, 300, 30, ui::color::text);
        ui::paragraph(list, type.regular, tr("No support links are configured for this build."), 240, 360, 24, 760, 38, ui::color::text2, 4);
        return;
    }
    const int selected = std::clamp(selected_, 0, static_cast<int>(links.size()) - 1);
    const auto &link = links[selected];
    list.rounded_rect({0, 0, 1920, 1080}, 0, ui::color::night0.with_alpha(.98f));
    ui::text(list, type.light, tr("Support Orbit"), 240, 190, 48, ui::color::text);
    ui::text(list, type.medium, tr("Orbit stays free."), 240, 300, 30, ui::color::text);
    ui::paragraph(list, type.regular, tr("If Orbit is useful to you, you can help cover the costs of AI tools, test consoles, hardware and servers."), 240, 360, 24, 760, 38, ui::color::text2, 4);
    ui::text(list, type.regular, tr("Support is entirely optional."), 240, 510, 21, ui::color::text3);
    // A viewport of four providers keeps the selected funding destination readable on TV.
    const int first = std::max(0, selected - 3);
    // Light buttons keep one width: a focused primary button grows, which made the selected one look wider.
    for (int i = first; i < std::min(first + 4, static_cast<int>(links.size())); ++i) {
        const float y = 558 + (i - first) * 78.0f;
        ui::button(list, type, {240, y, 760, 58}, links[i].label, ui::ButtonKind::light, i == selected ? 1.f : 0.f, true);
    }
    const float module = std::floor(400.f / (link.qr.size()+8));
    const float square = module * (link.qr.size()+8), left = 1190 + (400-square)/2;
    list.rounded_rect({left, 290, square, square}, 0, ui::Color{1,1,1,1});
    for (std::size_t y = 0; y < link.qr.size(); ++y) for (std::size_t x = 0; x < link.qr[y].size(); ++x)
        if (link.qr[y][x] == '1') list.rounded_rect({left+(x+4)*module, 290+(y+4)*module, module, module}, 0, ui::Color{0,0,0,1});
    ui::text_fit(list, type.regular, tr("Scan with your phone"), 1190, 750, 23, 420, ui::color::text);
    // Four lines at most, as before; a longer link ends in an ellipsis.
    const std::vector<std::string> lines = link_lines(type.regular, link.url, 18, 420);
    for (std::size_t i = 0; i < lines.size() && i < 4; ++i) {
        const bool cut = i == 3 && lines.size() > 4;
        ui::text_fit(list, type.regular, cut ? lines[i] + " \xE2\x80\xA6" : lines[i], 1190, 795 + 27.f * static_cast<float>(i), 18, 420, ui::color::text2);
    }
    if (!error_.empty()) ui::text_fit(list, type.regular, error_, 240, 910, 22, 1000, ui::color::text2);
}
std::vector<hui::ui::Hint> SupportView::hints() const {
    return {{hui::ui::Button::dpad, tr("Support options")}, {hui::ui::Button::cross, tr("Open support page")}, {hui::ui::Button::circle, tr("Back")}};
}
}
