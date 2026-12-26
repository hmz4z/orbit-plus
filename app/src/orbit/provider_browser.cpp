// Orbit Store TV app - Provider verification without the browser storefront.
// SPDX-License-Identifier: GPL-3.0-or-later
#include "orbit/screens.hpp"
#include "orbit/i18n.hpp"
#include "orbit/look.hpp"
#include <algorithm>
#include <cmath>

namespace orbit
{

namespace
{

bool can_open_ps4_browser(const Snapshot &state, const ActionState &action)
{
    const auto &browser = state.browser;
    return state.have_browser && state.link == Link::online && !action.busy &&
           browser.active && !browser.ps4_launched && browser.state != "validating" &&
           browser.state != "cancelled" && browser.state != "queued" && !browser.id.empty();
}

void draw_qr_card(ui::DrawList &list, const ui::Type &type, const std::vector<std::string> &qr,
                  const std::string &url, float x, float y, float box)
{
    if (qr.empty()) return;
    list.rounded_rect({x, y, box, box}, 18, ui::Color{1.0f, 1.0f, 1.0f, 1.0f});
    const float module = std::floor(box / static_cast<float>(qr.size() + 6));
    if (module < 1.0f) return;
    const float square = module * static_cast<float>(qr.size() + 6);
    const float ox = x + (box - square) * 0.5f + 3.0f * module;
    const float oy = y + (box - square) * 0.5f + 3.0f * module;
    for (std::size_t r = 0; r < qr.size(); ++r)
        for (std::size_t c = 0; c < qr[r].size(); ++c)
            if (qr[r][c] == '1')
                list.rounded_rect({ox + static_cast<float>(c) * module,
                                   oy + static_cast<float>(r) * module, module, module},
                                  0, ui::Color{0, 0, 0, 1});
    if (!url.empty())
        ui::text_fit(list, type.regular, url, x, y + box + 12.0f, 17, box, ui::color::text2);
}

} // namespace

bool App::provider_actionable() const
{
    const auto &state = ctx_.store.state();
    const auto &browser = state.browser;
    return state.have_browser && state.link == Link::online && !ctx_.store.browser_action().busy &&
           ((!browser.active && browser.state == "queued" && !browser.job_id.empty()) ||
            (browser.active && browser.state != "cancelled" && browser.state != "queued" && !browser.id.empty()));
}

void App::update_provider(const InputFrame &input, Feedback &feedback)
{
    const auto &state = ctx_.store.state();
    const auto &action = ctx_.store.browser_action();
    const bool open_ps4 = can_open_ps4_browser(state, action);
    const bool actionable = provider_actionable();
    const int count = actionable ? (open_ps4 ? 3 : 2) : 1;
    provider_focus_ = std::clamp(provider_focus_, 0, count - 1);
    if (input.is_pressed(Action::back))
    {
        provider_open_ = false; // Going back never cancels or starts a transfer.
        feedback.play(hui::audio::Cue::back);
        return;
    }
    if (input.nav != Direction::none)
    {
        const bool previous = input.nav == Direction::left || input.nav == Direction::up;
        const bool next = input.nav == Direction::right || input.nav == Direction::down;
        if (previous && provider_focus_ > 0) --provider_focus_;
        else if (next && provider_focus_ + 1 < count) ++provider_focus_;
        feedback.play(hui::audio::Cue::focus);
    }
    if (!input.is_pressed(Action::confirm)) return;
    feedback.play(hui::audio::Cue::select);
    if (provider_focus_ == count - 1)
    {
        provider_open_ = false;
        return;
    }
    if (!actionable) return;
    const auto &browser = state.browser;
    if (open_ps4 && provider_focus_ == 0)
    {
        ctx_.store.open_ps4_browser(browser.id);
        return;
    }
    if (browser.active) ctx_.store.cancel_browser(browser.id);
    else
    {
        provider_open_ = false;
        Intent next;
        next.kind = Intent::Kind::show_job;
        next.id = browser.job_id;
        handle_intent(next, feedback);
    }
}

static const char *phone_tip(const BrowserSession &browser)
{
    if (!browser.verify_url.empty())
        return tr("Scan the QR code on your phone (or open the URL) to pass verification in ~2 seconds and send the link to your PS4.");
    return tr("Open Orbit in a browser on your phone or computer to pass verification in seconds and send the download to this PS4.");
}

void App::draw_provider(Frame &frame) const
{
    auto &list = frame.overlay;
    const auto &state = ctx_.store.state();
    const auto &browser = state.browser;
    const auto &action = ctx_.store.browser_action();
    const auto &type = ctx_.type;
    const bool open_ps4 = can_open_ps4_browser(state, action);
    const bool show_qr = state.have_browser && browser.active && !browser.verify_qr.empty() &&
                         browser.state != "queued" && browser.state != "cancelled" && browser.state != "failed";
    const bool tip = state.have_browser && browser.active && browser.state != "queued" &&
                     browser.state != "cancelled" && browser.state != "failed";
    const bool queued = browser.state == "queued" && !browser.active;
    const bool actionable = provider_actionable();
    const int count = actionable ? (open_ps4 ? 3 : 2) : 1;
    const int focus = std::clamp(provider_focus_, 0, count - 1);
    const char *label = queued ? tr("View download")
        : action.busy || browser.state == "cancelled" ? tr("Cancelling…") : tr("Cancel verification");
    const char *heading = action.busy ? tr("Please wait\xE2\x80\xA6")
        : browser.state == "queued" ? tr("Added to Downloads")
        : !state.have_browser || browser.state == "failed" || browser.state == "idle"
            ? tr("Verification couldn't finish")
        : browser.state == "cancelled" ? tr("Verification cancelled")
        : browser.state == "validating" ? tr("Checking your file")
        : browser.state == "waiting-link"
            ? (browser.ps4_launched ? tr("Waiting for the download link") : tr("Verify on your phone (fast)"))
        : browser.state == "opening" ? tr("Opening the download page on your PS4…")
        : tr("Provider verification");
    const std::string message = !state.have_browser ? state.browser_error
        : browser.state == "idle" && !action.busy
            ? tr("This verification session is no longer active.") : browser.message;

    if (!look::is(look::Interface::store))
    {
        const bool busy = action.busy || browser.state == "validating" || browser.state == "waiting-link" ||
                          browser.state == "opening";
        const std::string kicker = std::string(tr("Provider verification")) +
                                   (browser.title.empty() ? std::string() : " \xC2\xB7 " + browser.title);
        if (look::is(look::Interface::panorama))
        {
            pano::Band band;
            band.kicker = kicker;
            band.title = heading;
            band.body = tr(std::string_view(message));
            if (tip) band.body += std::string(band.body.empty() ? "" : " ") + phone_tip(browser);
            band.error = tr(std::string_view(action.error));
            band.busy = busy;
            if (actionable && open_ps4)
            {
                pano::Button ps4 = pano::button(tr("Open on PS4 browser"));
                ps4.enabled = true;
                band.buttons.push_back(ps4);
            }
            if (actionable)
            {
                pano::Button cancel = pano::button(label);
                cancel.enabled = true;
                band.buttons.push_back(cancel);
            }
            band.buttons.push_back(pano::button(tr("Back")));
            band.focus = focus;
            pano::draw_band(ctx_, list, band, 1.0f);
        }
        else if (look::is(look::Interface::cinema))
        {
            cn::Title card;
            card.kicker = kicker;
            card.title = heading;
            card.body = tr(std::string_view(message));
            card.small = action.error.empty() && tip ? phone_tip(browser) : tr(std::string_view(action.error));
            card.spin = busy;
            int idx = 0;
            if (actionable && open_ps4)
            {
                cn::Button ps4 = cn::button(tr("Open on PS4 browser"), icons::Icon::link);
                ps4.has_icon = false;
                ps4.enabled = true;
                ps4.focus = focus == idx++;
                card.buttons.push_back(ps4);
            }
            if (actionable)
            {
                cn::Button cancel = cn::button(label, queued ? icons::Icon::down : icons::Icon::close);
                cancel.has_icon = false;
                cancel.enabled = true;
                cancel.focus = focus == idx++;
                card.buttons.push_back(cancel);
            }
            cn::Button back;
            back.label = tr("Back");
            back.primary = true;
            back.focus = focus == idx;
            card.buttons.push_back(back);
            cn::draw_title(ctx_, list, card, 1.0f);
        }
        else
        {
            xb::Band band;
            band.kicker = kicker;
            band.title = heading;
            band.body = tr(std::string_view(message));
            if (tip) band.note = phone_tip(browser);
            band.error = tr(std::string_view(action.error));
            band.busy = busy;
            if (actionable && open_ps4) band.buttons.push_back(tr("Open on PS4 browser"));
            if (actionable) band.buttons.push_back(label);
            band.buttons.push_back(tr("Back"));
            band.focus = focus;
            xb::draw_band(ctx_, list, band, 1.0f);
        }
        if (show_qr)
        {
            const ui::Rect qpanel{1520, 120, 320, 370};
            list.shadow(qpanel, 20, 24, ui::Color::rgb(0x000000, 0.45f));
            ui::surface(list, qpanel, 20, ui::color::night2);
            draw_qr_card(list, type, browser.verify_qr, browser.verify_url, 1545, 145, 270);
        }
        return;
    }

    list.rounded_rect({0,0,1920,1080},0,ui::Color::rgb(0x000000,0.72f));
    const ui::Rect panel{220,190,1480,700};
    list.shadow(panel,30,40,ui::Color::rgb(0x000000,0.4f));
    ui::surface(list,panel,30,ui::color::night2);
    const float left_w = show_qr ? 920.0f : 1380.0f;
    ui::text(list,type.medium,tr("Provider verification"),270,256,30,ui::color::text2);
    ui::text_fit(list,type.medium,browser.title.empty() ? tr("Provider verification") : browser.title,
                 270,315,36,left_w,ui::color::text);
    ui::paragraph(list,type.medium,heading,270,381,26,left_w,35,ui::color::text,2);
    ui::paragraph(list,type.regular,std::string(tr(std::string_view(message))),270,468,22,left_w,31,
                  ui::color::text2,4);
    if (!action.error.empty())
        ui::paragraph(list,type.regular,std::string(tr(std::string_view(action.error))),270,630,21,left_w,29,
                      ui::color::bad,3);
    else if (tip)
        ui::paragraph(list,type.regular,phone_tip(browser),270,630,21,left_w,29,ui::color::text2,3);
    if (show_qr)
        draw_qr_card(list, type, browser.verify_qr, browser.verify_url, 1265, 250, 380);

    const float by = 773.0f, bh = 65.0f;
    if (actionable && open_ps4)
    {
        ui::button(list, type, {270, by, 440, bh}, tr("Open on PS4 browser"),
                   ui::ButtonKind::secondary, focus == 0 ? 1 : 0, true, 22);
        ui::button(list, type, {735, by, 440, bh}, label,
                   ui::ButtonKind::secondary, focus == 1 ? 1 : 0, true, 22);
        ui::button(list, type, {1200, by, 450, bh}, tr("Back"),
                   ui::ButtonKind::light, focus == 2 ? 1 : 0, true, 22);
    }
    else if (actionable)
    {
        ui::button(list, type, {270, by, 675, bh}, label,
                   ui::ButtonKind::secondary, focus == 0 ? 1 : 0, true, 23);
        ui::button(list, type, {975, by, 675, bh}, tr("Back"),
                   ui::ButtonKind::light, focus == 1 ? 1 : 0, true, 23);
    }
    else
    {
        ui::button(list, type, {975, by, 675, bh}, tr("Back"),
                   ui::ButtonKind::light, 1, true, 23);
    }
}

} // namespace orbit
