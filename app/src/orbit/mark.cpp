// Orbit Plus TV app - The Orbital Plus mark, rasterised once into a texture.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "orbit/mark.hpp"

#include <algorithm>
#include <cmath>

namespace orbit::mark
{

namespace
{

// The icon's geometry in its 512-unit design space (Variant 4B).
constexpr float kCx = 256.0f;
constexpr float kCy = 256.0f;
constexpr float kPlanet = 78.0f;
constexpr float kRingR = 164.0f;
constexpr float kStroke = 18.0f;
// Upper-right arc gap centred at -45 deg (screen coords, +y down).
constexpr float kGapStart = -1.3376f; // ~-76.6 deg
constexpr float kGapEnd = -0.2332f;   // ~-13.4 deg
constexpr float kCap1X = kCx + kRingR * 0.2312f;
constexpr float kCap1Y = kCy + kRingR * (-0.9729f);
constexpr float kCap2X = kCx + kRingR * 0.9729f;
constexpr float kCap2Y = kCy + kRingR * (-0.2312f);
// Floating cyan plus nestled in the upper-right opening.
constexpr float kPlusX = 382.0f;
constexpr float kPlusY = 130.0f;
constexpr float kPlusHalfLen = 37.0f; // capsule spine half-length (total 108 with r=17)
constexpr float kPlusRadius = 17.0f;
// #38bdf8 sky-cyan accent for the plus.
constexpr float kPlusR = 56.0f / 255.0f;
constexpr float kPlusG = 189.0f / 255.0f;
constexpr float kPlusB = 248.0f / 255.0f;

float capsule_dist(float dx, float dy, float half_len)
{
    const float cy = std::clamp(dy, -half_len, half_len);
    const float ry = dy - cy;
    return std::sqrt(dx * dx + ry * ry);
}

bool hit_ring(float u, float v)
{
    const float dx = u - kCx;
    const float dy = v - kCy;
    const float r = std::sqrt(dx * dx + dy * dy);
    const float ang = std::atan2(dy, dx);
    if (!(ang > kGapStart && ang < kGapEnd) && std::fabs(r - kRingR) <= kStroke)
        return true;
    const float d1x = u - kCap1X, d1y = v - kCap1Y;
    if (d1x * d1x + d1y * d1y <= kStroke * kStroke)
        return true;
    const float d2x = u - kCap2X, d2y = v - kCap2Y;
    return d2x * d2x + d2y * d2y <= kStroke * kStroke;
}

bool hit_plus(float u, float v)
{
    const float dx = u - kPlusX;
    const float dy = v - kPlusY;
    return capsule_dist(dx, dy, kPlusHalfLen) <= kPlusRadius ||
           capsule_dist(dy, dx, kPlusHalfLen) <= kPlusRadius;
}

} // namespace

image::Pixels render(int size, float ring_alpha)
{
    image::Pixels out;
    if (size <= 0)
        return out;
    out.width = size;
    out.height = size;
    out.rgba.assign(static_cast<std::size_t>(size) * size * 4, 0);
    const float scale = 512.0f / static_cast<float>(size);
    constexpr int kSamples = 4;
    for (int py = 0; py < size; ++py)
    {
        for (int px = 0; px < size; ++px)
        {
            float r_sum = 0.0f, g_sum = 0.0f, b_sum = 0.0f, a_sum = 0.0f;
            for (int sy = 0; sy < kSamples; ++sy)
            {
                for (int sx = 0; sx < kSamples; ++sx)
                {
                    const float u = (static_cast<float>(px) + (sx + 0.5f) / kSamples) * scale;
                    const float v = (static_cast<float>(py) + (sy + 0.5f) / kSamples) * scale;
                    const float dx = u - kCx;
                    const float dy = v - kCy;
                    if (dx * dx + dy * dy <= kPlanet * kPlanet)
                    {
                        r_sum += 1.0f;
                        g_sum += 1.0f;
                        b_sum += 1.0f;
                        a_sum += 1.0f;
                    }
                    else if (hit_plus(u, v))
                    {
                        r_sum += kPlusR;
                        g_sum += kPlusG;
                        b_sum += kPlusB;
                        a_sum += 1.0f;
                    }
                    else if (hit_ring(u, v))
                    {
                        r_sum += ring_alpha;
                        g_sum += ring_alpha;
                        b_sum += ring_alpha;
                        a_sum += ring_alpha;
                    }
                }
            }
            const float a = a_sum / static_cast<float>(kSamples * kSamples);
            std::uint8_t *pixel = out.rgba.data() + (static_cast<std::size_t>(py) * size + px) * 4;
            if (a_sum > 1e-6f)
            {
                pixel[0] = static_cast<std::uint8_t>(std::clamp((r_sum / a_sum) * 255.0f + 0.5f, 0.0f, 255.0f));
                pixel[1] = static_cast<std::uint8_t>(std::clamp((g_sum / a_sum) * 255.0f + 0.5f, 0.0f, 255.0f));
                pixel[2] = static_cast<std::uint8_t>(std::clamp((b_sum / a_sum) * 255.0f + 0.5f, 0.0f, 255.0f));
            }
            else
            {
                pixel[0] = pixel[1] = pixel[2] = 0;
            }
            pixel[3] = static_cast<std::uint8_t>(std::clamp(a * 255.0f + 0.5f, 0.0f, 255.0f));
        }
    }
    return out;
}

void draw_light(hui::gfx::DrawList &list, float x, float y, float size, float phase, float opacity)
{
    const float scale = size / 512.0f;
    constexpr int kTrail = 14;
    for (int k = kTrail - 1; k >= 0; --k)
    {
        float p = phase - static_cast<float>(k) * 0.011f;
        p -= std::floor(p);
        const float t = p * 6.2831853f - 3.1415927f;
        const bool in_gap = t > kGapStart && t < kGapEnd;
        const float u = kCx + kRingR * std::cos(t);
        const float v = kCy + kRingR * std::sin(t);
        const float fade = 1.0f - static_cast<float>(k) / kTrail;
        const float alpha = fade * fade * opacity;
        const float r = kStroke * scale * (0.55f + 0.45f * fade);
        const float cx = x + u * scale;
        const float cy = y + v * scale;
        const std::uint32_t hex = in_gap ? 0x38bdf8u : 0xffffffu;
        if (k == 0)
            list.glow({cx - r, cy - r, 2 * r, 2 * r}, r, r * 2.6f,
                      hui::gfx::Color::rgb(hex, 0.55f * opacity));
        list.circle(cx, cy, r, hui::gfx::Color::rgb(hex, alpha));
    }
}

} // namespace orbit::mark
