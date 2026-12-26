// Orbit Store TV app - Custom source modals (Settings -> Download sources).
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Two controller overlays used by Settings -> Download sources:
// - URL form: type or paste an HTTPS .gssource / JSON source URL (plus an optional
//   display name) using the active look's on-screen keyboard.
// - Drive scanner: lists .gssource and .json files discovered on USB and PS4 storage.

#include "orbit/screens.hpp"
#include "orbit/i18n.hpp"
#include "orbit/icons.hpp"
#include "orbit/look.hpp"

#include <algorithm>

namespace orbit
{

namespace
{

constexpr float kLeft = 360.0f;
constexpr float kWidth = 1200.0f;
constexpr float kTop = 190.0f;
constexpr float kRow = 74.0f;
constexpr float kValueX = 250.0f;
constexpr int kVisibleFiles = 6;
constexpr std::size_t kUrlLimit = 2047;
constexpr std::size_t kNameLimit = 120;

void pop_character(std::string &text)
{
    if (text.empty())
        return;
    std::size_t at = text.size() - 1;
    while (at > 0 && (static_cast<unsigned char>(text[at]) & 0xc0) == 0x80)
        --at;
    text.resize(at);
}

std::string tail(const std::string &link, std::size_t keep)
{
    return link.size() <= keep ? link : "\xE2\x80\xA6" + link.substr(link.size() - keep);
}

} // namespace

CustomSourceForm::CustomSourceForm(Context &context) : ctx_(context)
{
    keyboard_.style.bindings = hui::ui::KeyboardBindings::standard();
}

void CustomSourceForm::reset_common()
{
    url_.clear();
    name_.clear();
    target_id_.clear();
    target_name_.clear();
    had_url_ = false;
    row_ = 0;
    button_ = 0;
    file_scroll_ = 0;
    typing_ = false;
    typing_field_ = Field::url;
    waiting_ = false;
    serial_ = ctx_.store.setting_result().serial;
    error_.clear();
    open_ = true;
    in_.snap(0.0f);
    in_.target = 1.0f;
}

void CustomSourceForm::open_url()
{
    mode_ = Mode::url;
    reset_common();
}

void CustomSourceForm::open_update_url(std::string source_id, std::string source_name, std::string current_url)
{
    mode_ = Mode::update_url;
    reset_common();
    target_id_ = std::move(source_id);
    target_name_ = std::move(source_name);
    url_ = std::move(current_url);
    had_url_ = !url_.empty();
}

void CustomSourceForm::open_files()
{
    mode_ = Mode::files;
    reset_common();
    waiting_ = true;
    serial_ = ctx_.store.setting_result().serial;
    ctx_.store.scan_custom_source_files();
}

void CustomSourceForm::close()
{
    typing_ = false;
    waiting_ = false;
    open_ = false;
}

CustomSourceForm::Result CustomSourceForm::update(const InputFrame &input, float dt, Feedback &feedback)
{
    in_.update(dt);
    if (!open_)
        return Result::none;

    if (look::is(look::Interface::cinema))
    {
        cn::keyboard_look(keyboard_.style);
        keyboard_.set_bounds(cn::keyboard_keys());
    }
    else if (look::is(look::Interface::panorama))
    {
        pano::keyboard_look(keyboard_.style);
        keyboard_.set_bounds(pano::keyboard_keys());
    }
    else
    {
        const bool crossbar = look::is(look::Interface::crossbar);
        xb::keyboard_look(keyboard_.style, crossbar);
        keyboard_.set_bounds(crossbar ? xb::keyboard_keys() : ui::Rect{320.0f, 590.0f, 1280.0f, 400.0f});
    }

    const std::size_t limit = typing_field_ == Field::url ? kUrlLimit : kNameLimit;
    keyboard_.style.bindings = hui::ui::KeyboardBindings::standard();
    keyboard_.style.max_length = static_cast<int>(limit);
    keyboard_.style.done_label = tr("Done");
    keyboard_.set_active(typing_);
    keyboard_.update(dt);

    const SettingResult &result = ctx_.store.setting_result();
    if (waiting_ && result.serial != serial_ && !result.busy)
    {
        serial_ = result.serial;
        waiting_ = false;
        if (result.error.empty())
        {
            if (result.setting == Setting::custom_source_scan_files)
            {
                row_ = 0;
                button_ = 0;
                file_scroll_ = 0;
                return Result::none;
            }
            close();
            feedback.play(hui::audio::Cue::modal_close);
            return Result::added;
        }
        error_ = result.error;
    }

    if ((mode_ == Mode::url || mode_ == Mode::update_url) && typing_)
    {
        const hui::ui::Event event = keyboard_.handle(input, feedback);
        std::string &text = typing_field_ == Field::url ? url_ : name_;
        for (int i = 0; i < keyboard_.erased(); ++i)
            pop_character(text);
        std::string typed = keyboard_.typed();
        if (typing_field_ == Field::url)
            typed.erase(std::remove(typed.begin(), typed.end(), ' '), typed.end());
        if (text.size() + typed.size() <= limit)
            text += typed;
        keyboard_.set_length(static_cast<int>(text.size()));
        if (event == hui::ui::Event::activated || event == hui::ui::Event::cancelled)
        {
            typing_ = false;
            if (event == hui::ui::Event::activated && typing_field_ == Field::url && row_ == 0)
                row_ = mode_ == Mode::update_url ? 1 : 2;
            feedback.play(hui::audio::Cue::modal_close);
        }
        return Result::none;
    }

    if (input.is_pressed(Action::back))
    {
        if (waiting_ && (mode_ == Mode::url || mode_ == Mode::update_url))
            refuse(feedback, input);
        else
        {
            close();
            feedback.play(hui::audio::Cue::back);
            return Result::closed;
        }
        return Result::none;
    }

    if (mode_ == Mode::files)
    {
        const auto &files = ctx_.store.state().custom_source_files;
        const int file_count = static_cast<int>(files.size());
        const int btn_row = file_count;
        row_ = std::clamp(row_, 0, btn_row);
        if (input.nav == Direction::up || input.nav == Direction::down)
        {
            const int to = row_ + (input.nav == Direction::down ? 1 : -1);
            if (to >= 0 && to <= btn_row)
            {
                row_ = to;
                if (row_ < file_count)
                {
                    if (row_ < file_scroll_)
                        file_scroll_ = row_;
                    else if (row_ >= file_scroll_ + kVisibleFiles)
                        file_scroll_ = row_ - kVisibleFiles + 1;
                }
                feedback.play(hui::audio::Cue::focus);
            }
            else
            {
                refuse(feedback, input);
            }
        }
        else if (input.nav == Direction::left || input.nav == Direction::right)
        {
            const int to = button_ + (input.nav == Direction::right ? 1 : -1);
            if (row_ == btn_row && to >= 0 && to < 2)
            {
                button_ = to;
                feedback.play(hui::audio::Cue::focus);
            }
            else
            {
                refuse(feedback, input);
            }
        }
        else if (input.is_pressed(Action::confirm))
        {
            if (row_ == btn_row && button_ == 1 && !waiting_)
            {
                close();
                feedback.play(hui::audio::Cue::back);
                return Result::closed;
            }
            if (waiting_ || result.busy)
            {
                refuse(feedback, input);
            }
            else if (row_ == btn_row && button_ == 0)
            {
                waiting_ = true;
                serial_ = result.serial;
                error_.clear();
                ctx_.store.scan_custom_source_files();
                feedback.play(hui::audio::Cue::select);
            }
            else if (row_ < file_count)
            {
                const LocalSourceFile &picked = files[static_cast<std::size_t>(row_)];
                waiting_ = true;
                serial_ = result.serial;
                error_.clear();
                ctx_.store.add_custom_source_file(picked.storage_id, picked.path);
                feedback.play(hui::audio::Cue::select);
            }
            else
            {
                refuse(feedback, input);
            }
        }
        return Result::none;
    }

    if (mode_ == Mode::update_url)
    {
        const bool ready = url_.rfind("https://", 0) == 0 && url_.size() > 8;
        const int btn_count = had_url_ ? 3 : 2;
        const int cancel_idx = btn_count - 1;
        button_ = std::clamp(button_, 0, btn_count - 1);
        if (input.nav == Direction::up || input.nav == Direction::down)
        {
            const int to = row_ + (input.nav == Direction::down ? 1 : -1);
            if (to >= 0 && to <= 1)
            {
                row_ = to;
                feedback.play(hui::audio::Cue::focus);
            }
            else
            {
                refuse(feedback, input);
            }
        }
        else if (input.nav == Direction::left || input.nav == Direction::right)
        {
            const int to = button_ + (input.nav == Direction::right ? 1 : -1);
            if (row_ == 1 && to >= 0 && to < btn_count)
            {
                button_ = to;
                feedback.play(hui::audio::Cue::focus);
            }
            else
            {
                refuse(feedback, input);
            }
        }
        else if (input.is_pressed(Action::confirm))
        {
            if (row_ == 1 && button_ == cancel_idx && !waiting_)
            {
                close();
                feedback.play(hui::audio::Cue::back);
                return Result::closed;
            }
            if (waiting_ || result.busy)
            {
                refuse(feedback, input);
            }
            else if (row_ == 1 && button_ == 0)
            {
                if (!ready)
                    refuse(feedback, input);
                else
                {
                    waiting_ = true;
                    serial_ = result.serial;
                    error_.clear();
                    ctx_.store.set_custom_source_url(target_id_, url_);
                    feedback.play(hui::audio::Cue::select);
                }
            }
            else if (row_ == 1 && had_url_ && button_ == 1)
            {
                waiting_ = true;
                serial_ = result.serial;
                error_.clear();
                ctx_.store.set_custom_source_url(target_id_, {});
                feedback.play(hui::audio::Cue::select);
            }
            else
            {
                typing_ = true;
                typing_field_ = Field::url;
                keyboard_.enter();
                keyboard_.set_length(static_cast<int>(url_.size()));
                feedback.play(hui::audio::Cue::modal_open);
            }
        }
        return Result::none;
    }

    // Mode::url
    const bool ready = url_.rfind("https://", 0) == 0 && url_.size() > 8;
    if (input.nav == Direction::up || input.nav == Direction::down)
    {
        const int to = row_ + (input.nav == Direction::down ? 1 : -1);
        if (to >= 0 && to <= 2)
        {
            row_ = to;
            feedback.play(hui::audio::Cue::focus);
        }
        else
        {
            refuse(feedback, input);
        }
    }
    else if (input.nav == Direction::left || input.nav == Direction::right)
    {
        const int to = button_ + (input.nav == Direction::right ? 1 : -1);
        if (row_ == 2 && to >= 0 && to < 2)
        {
            button_ = to;
            feedback.play(hui::audio::Cue::focus);
        }
        else
        {
            refuse(feedback, input);
        }
    }
    else if (input.is_pressed(Action::confirm))
    {
        if (row_ == 2 && button_ == 1 && !waiting_)
        {
            close();
            feedback.play(hui::audio::Cue::back);
            return Result::closed;
        }
        if (waiting_ || result.busy)
        {
            refuse(feedback, input);
        }
        else if (row_ == 2)
        {
            if (!ready)
                refuse(feedback, input);
            else
            {
                waiting_ = true;
                serial_ = result.serial;
                error_.clear();
                ctx_.store.add_custom_source_url(url_, name_);
                feedback.play(hui::audio::Cue::select);
            }
        }
        else
        {
            typing_ = true;
            typing_field_ = row_ == 0 ? Field::url : Field::name;
            keyboard_.enter();
            keyboard_.set_length(static_cast<int>((row_ == 0 ? url_ : name_).size()));
            feedback.play(hui::audio::Cue::modal_open);
        }
    }
    return Result::none;
}

void CustomSourceForm::draw(Frame &frame) const
{
    if (!open_)
        return;
    const ui::Type &type = ctx_.type;
    const Snapshot &state = ctx_.store.state();
    const SettingResult &result = ctx_.store.setting_result();
    hui::gfx::DrawList &overlay = frame.overlay;
    overlay.push_opacity(in_.value);
    overlay.rounded_rect({0.0f, 0.0f, 1920.0f, 1080.0f}, 0.0f, ui::color::night0.with_alpha(0.92f));

    if ((mode_ == Mode::url || mode_ == Mode::update_url) && typing_)
    {
        const bool is_url = typing_field_ == Field::url;
        ui::text_fit(overlay, type.light,
                     mode_ == Mode::update_url ? tr("Update link") : (is_url ? tr("Source link") : tr("Display name")),
                     320.0f, 395.0f, 46.0f, 1280.0f, ui::color::text);
        const std::string display = is_url
                                        ? (url_.empty() ? std::string("https://") : tail(url_, 72))
                                        : (name_.empty() ? std::string(tr("Optional")) : name_);
        const bool empty = is_url ? url_.empty() : name_.empty();
        ui::text_fit(overlay, type.regular, display, 320.0f, 520.0f, 30.0f, 1280.0f,
                     empty ? ui::color::text3 : ui::color::text);
        hui::ui::Canvas canvas{overlay, ctx_.fonts, frame.glass_texture, ctx_.clock};
        keyboard_.draw(canvas);
        overlay.pop_opacity();
        return;
    }

    if (mode_ == Mode::files)
    {
        ui::text_fit(overlay, type.light, tr("Add source from USB or storage"), kLeft, kTop + 44.0f,
                     44.0f, kWidth, ui::color::text);
        ui::paragraph(overlay, type.regular,
                      tr("Select a .gssource archive or JSON package list found on a connected drive."),
                      kLeft, kTop + 98.0f, 20.0f, kWidth, 30.0f, ui::color::text2, 2);

        const auto &files = state.custom_source_files;
        float y = kTop + 154.0f;
        if (files.empty())
        {
            const ui::Rect box{kLeft, y, kWidth, 88.0f};
            ui::surface(overlay, box, 14.0f, ui::color::field);
            ui::text_fit(overlay, type.regular,
                         waiting_ ? tr("Scanning connected drives\xE2\x80\xA6")
                                  : tr("No .gssource or .json files found on connected drives."),
                         box.x + 24.0f, box.cy() + 8.0f, 21.0f, box.w - 48.0f, ui::color::text2);
            y += 108.0f;
        }
        else
        {
            const int end = std::min(static_cast<int>(files.size()), file_scroll_ + kVisibleFiles);
            for (int i = file_scroll_; i < end; ++i)
            {
                const LocalSourceFile &f = files[static_cast<std::size_t>(i)];
                const ui::Rect r{kLeft, y, kWidth, kRow - 8.0f};
                ui::focus_ring(overlay, r, 14.0f, i == row_ ? 1.0f : 0.0f);
                ui::surface(overlay, r, 14.0f, i == row_ ? ui::color::field_open : ui::color::field);
                ui::text_fit(overlay, type.medium, f.name, r.x + 24.0f, r.cy() - 4.0f, 21.0f,
                             r.w - 220.0f, ui::color::text);
                ui::text_fit(overlay, type.regular,
                             i18n::place(f.drive_label) + " \xC2\xB7 " + f.path,
                             r.x + 24.0f, r.cy() + 20.0f, 16.0f, r.w - 220.0f, ui::color::text2);
                ui::text(overlay, type.regular, format_bytes(f.size_bytes), r.x + r.w - 24.0f,
                         r.cy() + 6.0f, 18.0f, ui::color::text2, ui::Align::right);
                y += kRow;
            }
            if (static_cast<int>(files.size()) > kVisibleFiles)
            {
                ui::text_fit(overlay, type.regular,
                             tr("Showing {from}\xE2\x80\x93{to} of {total}",
                                {{"from", std::to_string(file_scroll_ + 1)},
                                 {"to", std::to_string(end)},
                                 {"total", std::to_string(files.size())}}),
                             kLeft, y + 6.0f, 16.0f, kWidth, ui::color::text3);
                y += 28.0f;
            }
        }
        y += 12.0f;
        const int btn_row = static_cast<int>(files.size());
        const std::string labels[] = {waiting_ ? tr("Working\xE2\x80\xA6") : tr("Scan again"), tr("Close")};
        float x = kLeft;
        for (int b = 0; b < 2; ++b)
        {
            const ui::ButtonKind kind = b == 0 ? ui::ButtonKind::primary : ui::ButtonKind::secondary;
            const float w = ui::button_width(type, labels[b], 21.0f, kind);
            const bool enabled = b == 1 ? !waiting_ : !waiting_ && !result.busy;
            ui::button(overlay, type, {x, y, w, ui::kButtonHeight}, labels[b], kind,
                       row_ == btn_row && b == button_ ? 1.0f : 0.0f, enabled, 21.0f);
            x += w + 16.0f;
        }
        y += ui::kButtonHeight + 22.0f;
        if (!error_.empty())
            ui::paragraph(overlay, type.regular, error_, kLeft, y + 14.0f, 20.0f, kWidth, 28.0f, ui::color::bad, 2);
        overlay.pop_opacity();
        return;
    }

    if (mode_ == Mode::update_url)
    {
        ui::text_fit(overlay, type.light, tr("Auto-update link"), kLeft, kTop + 44.0f, 46.0f, kWidth,
                     ui::color::text);
        ui::paragraph(overlay, type.regular,
                      tr("Set an HTTPS .gssource, .json, or GitHub releases URL for {name}. Orbit checks on startup and every 6 hours.",
                         {{"name", target_name_.empty() ? target_id_ : target_name_}}),
                      kLeft, kTop + 100.0f, 21.0f, kWidth, 32.0f, ui::color::text2, 2);
        const bool ready = url_.rfind("https://", 0) == 0 && url_.size() > 8;
        float y = kTop + 186.0f;
        const ui::Rect r{kLeft, y, kWidth, kRow - 12.0f};
        ui::focus_ring(overlay, r, 14.0f, row_ == 0 ? 1.0f : 0.0f);
        ui::surface(overlay, r, 14.0f, row_ == 0 ? ui::color::field_open : ui::color::field);
        ui::text_fit(overlay, type.regular, tr("Update link"), r.x + 24.0f, r.cy() + 8.0f, 20.0f,
                     kValueX - 40.0f, ui::color::text2);
        const std::string display = url_.empty() ? std::string("https://") : tail(url_, 62);
        ui::text_fit(overlay, type.medium, display, r.x + kValueX, r.cy() + 8.0f, 22.0f,
                     r.w - kValueX - 24.0f, url_.empty() ? ui::color::text3 : ui::color::text);
        y += kRow + 12.0f;

        const std::string save_label = waiting_
                                           ? (state.custom_sources.task_message.empty()
                                                  ? std::string(tr("Checking\xE2\x80\xA6"))
                                                  : state.custom_sources.task_message)
                                           : std::string(tr("Save & check"));
        std::vector<std::string> labels;
        labels.push_back(save_label);
        if (had_url_)
            labels.push_back(std::string(tr("Clear URL")));
        labels.push_back(std::string(tr("Cancel")));
        const int cancel_idx = static_cast<int>(labels.size()) - 1;
        float x = kLeft;
        for (int b = 0; b < static_cast<int>(labels.size()); ++b)
        {
            const ui::ButtonKind kind = b == 0 ? ui::ButtonKind::primary : ui::ButtonKind::secondary;
            const float w = ui::button_width(type, labels[static_cast<std::size_t>(b)], 21.0f, kind);
            const bool enabled = b == cancel_idx ? !waiting_
                                 : b == 0        ? (!waiting_ && !result.busy && ready)
                                                 : (!waiting_ && !result.busy);
            ui::button(overlay, type, {x, y, w, ui::kButtonHeight}, labels[static_cast<std::size_t>(b)], kind,
                       row_ == 1 && b == button_ ? 1.0f : 0.0f, enabled, 21.0f);
            x += w + 16.0f;
        }
        y += ui::kButtonHeight + 22.0f;
        if (!error_.empty())
        {
            ui::paragraph(overlay, type.regular, error_, kLeft, y + 14.0f, 21.0f, kWidth, 30.0f, ui::color::bad, 2);
            y += 70.0f;
        }
        if (!state.address.empty())
            ui::paragraph(overlay, type.regular,
                          tr("Tip: it is faster to paste long links from your phone or PC at {address} under "
                             "App settings \xE2\x86\x92 Download sources.",
                             {{"address", "http://" + state.address + ":34177"}}),
                          kLeft, y + 10.0f, 18.0f, kWidth, 28.0f, ui::color::text3, 2);
        overlay.pop_opacity();
        return;
    }

    // Mode::url
    ui::text_fit(overlay, type.light, tr("Add custom source link"), kLeft, kTop + 44.0f, 46.0f, kWidth,
                 ui::color::text);
    ui::paragraph(overlay, type.regular,
                  tr("Add a .gssource ZIP link, JSON package list, or GitHub releases URL."),
                  kLeft, kTop + 100.0f, 21.0f, kWidth, 32.0f, ui::color::text2, 2);
    const bool ready = url_.rfind("https://", 0) == 0 && url_.size() > 8;
    float y = kTop + 170.0f;
    for (int i = 0; i < 2; ++i)
    {
        const ui::Rect r{kLeft, y, kWidth, kRow - 12.0f};
        ui::focus_ring(overlay, r, 14.0f, i == row_ ? 1.0f : 0.0f);
        ui::surface(overlay, r, 14.0f, i == row_ ? ui::color::field_open : ui::color::field);
        if (i == 0)
        {
            ui::text_fit(overlay, type.regular, tr("Source link"), r.x + 24.0f, r.cy() + 8.0f, 20.0f,
                         kValueX - 40.0f, ui::color::text2);
            const std::string display = url_.empty() ? std::string("https://") : tail(url_, 62);
            ui::text_fit(overlay, type.medium, display, r.x + kValueX, r.cy() + 8.0f, 22.0f,
                         r.w - kValueX - 24.0f, url_.empty() ? ui::color::text3 : ui::color::text);
        }
        else
        {
            ui::text_fit(overlay, type.regular, tr("Display name"), r.x + 24.0f, r.cy() + 8.0f, 20.0f,
                         kValueX - 40.0f, ui::color::text2);
            const std::string display = name_.empty() ? std::string(tr("Optional")) : name_;
            ui::text_fit(overlay, type.medium, display, r.x + kValueX, r.cy() + 8.0f, 22.0f,
                         r.w - kValueX - 24.0f, name_.empty() ? ui::color::text3 : ui::color::text);
        }
        y += kRow;
    }
    y += 12.0f;
    const std::string add_label = waiting_
                                      ? (state.custom_sources.task_message.empty()
                                             ? std::string(tr("Adding source\xE2\x80\xA6"))
                                             : state.custom_sources.task_message)
                                      : std::string(tr("Add source"));
    const std::string labels[] = {add_label, std::string(tr("Cancel"))};
    float x = kLeft;
    for (int b = 0; b < 2; ++b)
    {
        const ui::ButtonKind kind = b == 0 ? ui::ButtonKind::primary : ui::ButtonKind::secondary;
        const float w = ui::button_width(type, labels[b], 21.0f, kind);
        const bool enabled = b == 1 ? !waiting_ : !waiting_ && !result.busy && ready;
        ui::button(overlay, type, {x, y, w, ui::kButtonHeight}, labels[b], kind,
                   row_ == 2 && b == button_ ? 1.0f : 0.0f, enabled, 21.0f);
        x += w + 16.0f;
    }
    y += ui::kButtonHeight + 22.0f;
    if (!error_.empty())
    {
        ui::paragraph(overlay, type.regular, error_, kLeft, y + 14.0f, 21.0f, kWidth, 30.0f, ui::color::bad, 2);
        y += 70.0f;
    }
    if (!state.address.empty())
        ui::paragraph(overlay, type.regular,
                      tr("You can also upload .gssource or .json files from a phone or computer at {address} under "
                         "App settings \xE2\x86\x92 Download sources.",
                         {{"address", "http://" + state.address + ":34177"}}),
                      kLeft, y + 10.0f, 18.0f, kWidth, 28.0f, ui::color::text3, 2);
    overlay.pop_opacity();
}

std::vector<hui::ui::Hint> CustomSourceForm::hints() const
{
    if (typing_)
        return {{hui::ui::Button::cross, tr("Select")}, {hui::ui::Button::circle, tr("Back")}};
    return {{hui::ui::Button::cross, tr("Choose")}, {hui::ui::Button::circle, tr("Cancel")}};
}

} // namespace orbit
