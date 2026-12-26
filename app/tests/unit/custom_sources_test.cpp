// Orbit Store TV app - Custom sources parsing, Store sync, and multi-look rendering.
// SPDX-License-Identifier: GPL-3.0-or-later

#include "fixture.hpp"
#include "orbit/i18n.hpp"
#include "orbit/json.hpp"
#include "orbit/look.hpp"
#include "orbit/screens.hpp"
#include "support.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cmath>
#include <string>
#include <vector>

namespace orbit
{
namespace
{

using test::json_reply;
using test::ScriptedTransport;

TEST(CustomSourcesModel, ParsesStatusFilesGameOptionsAndDownloadStatus)
{
    json::Value sys;
    ASSERT_TRUE(json::parse(
        R"({"version":"0.2.6","platform":"ps4","paired":true,"catalogueRevision":5,"customSourcesOnly":true,"customSourcesRevision":12})",
        &sys));
    const System system = parse_system(sys);
    EXPECT_TRUE(system.custom_sources_only);
    EXPECT_EQ(system.custom_sources_revision, 12);

    json::Value cs_val;
    ASSERT_TRUE(json::parse(
        R"({"customSourcesOnly":true,"revision":4,"taskState":"idle","taskMessage":"","busy":false,"sources":[{"id":"s1","name":"DemoSource","kind":"gssource","version":"1.2.0","previousVersion":"1.1.0","description":"Desc","publisher":"Pub","url":"https://example.com/a.gssource","origin":"url","enabled":true,"updatedRecently":true,"titleCount":1601,"releaseCount":6241,"error":""}]})",
        &cs_val));
    const CustomSourcesState cs = parse_custom_sources(cs_val);
    EXPECT_TRUE(cs.known);
    EXPECT_TRUE(cs.custom_sources_only);
    EXPECT_EQ(cs.revision, 4);
    EXPECT_TRUE(cs.has_updated());
    EXPECT_TRUE(cs.has_enabled());
    EXPECT_TRUE(cs.has_remote());
    ASSERT_EQ(cs.sources.size(), 1u);
    EXPECT_EQ(cs.sources[0].name, "DemoSource");
    EXPECT_EQ(cs.sources[0].previous_version, "1.1.0");
    EXPECT_EQ(cs.sources[0].title_count, 1601);

    json::Value files_val;
    ASSERT_TRUE(json::parse(
        R"([{"storageId":"usb0","driveLabel":"USB drive","path":"sources/demo.gssource","name":"demo.gssource","sizeBytes":2048}])",
        &files_val));
    const auto files = parse_local_source_files(files_val);
    ASSERT_EQ(files.size(), 1u);
    EXPECT_EQ(files[0].storage_id, "usb0");
    EXPECT_EQ(files[0].path, "sources/demo.gssource");

    json::Value game_val;
    ASSERT_TRUE(json::parse(
        R"json({"id":"cs-g1","title":"Classic Sample","titleId":"SLES12345","releases":[
        {"id":"cs-r1","gameId":"cs-g1","titleId":"SLES12345","platform":"ps4","title":"Classic Sample","provider":"MySource","sourceId":"custom","customSource":true,"customSourceId":"s1","format":"PKG","version":"1.00","filename":"game.pkg","label":"Base Game (Direct)","packageKind":"game","sizeBytes":536870912,"sha256":"abcd","archivePassword":"pw7","downloadMode":"direct","directAvailable":true,"browserAvailable":false},
        {"id":"cs-r2","gameId":"cs-g1","titleId":"SLES12345","platform":"ps4","title":"Classic Sample","provider":"Mega","sourceId":"custom","customSource":true,"customSourceId":"s1","format":"Unknown","version":"1.00","filename":"","label":"Mega Mirror","packageKind":"game","sizeBytes":-1,"downloadMode":"external","externalUrl":"https://mega.nz/file/abc","sourcePageUrl":"https://example.com/post","directAvailable":false,"browserAvailable":false}
        ]})json",
        &game_val));
    const auto rels = parse_custom_game_releases(game_val);
    ASSERT_EQ(rels.size(), 2u);
    EXPECT_TRUE(rels[0].custom_source);
    EXPECT_EQ(rels[0].custom_source_id, "s1");
    EXPECT_EQ(rels[0].package_kind, "game");
    EXPECT_EQ(rels[0].label, "Base Game (Direct)");
    EXPECT_EQ(rels[0].sha256, "abcd");
    EXPECT_EQ(rels[0].archive_password, "pw7");
    EXPECT_EQ(rels[0].download_mode, "direct");
    EXPECT_EQ(format_release_size(-1.0), "Size checked on download");

    EXPECT_TRUE(rels[1].is_external());
    EXPECT_EQ(rels[1].external_url, "https://mega.nz/file/abc");
    EXPECT_EQ(rels[1].source_page_url, "https://example.com/post");

    // Unknown custom source size must not block SpacePlan before download headers settle.
    Drive drive;
    drive.id = "usb0";
    drive.free_bytes = 500.0e6;
    drive.projected_free_bytes = 500.0e6;
    EXPECT_TRUE(plan_space(rels[1], drive, {}).enough);

    json::Value dl_val;
    ASSERT_TRUE(json::parse(
        R"({"state":"checking","message":"Checking the download link…","releaseId":"cs-r1","jobId":""})",
        &dl_val));
    const CustomDownloadStatus dl = parse_custom_download_status(dl_val);
    EXPECT_EQ(dl.state, "checking");
    EXPECT_EQ(dl.release_id, "cs-r1");
}

TEST(CustomSourcesStore, MergesCustomCatalogRespectsOnlyModeHydratesOptionsAndDownloads)
{
    host::Fixture fixture(host::FixtureMode::normal);
    ScriptedTransport transport;
    bool cs_only = false;
    int cs_rev = 1;
    int dl_polls = 0;

    transport.reply = [&](const http::Request &request) -> http::Response
    {
        if (request.path == "/api/v1/system")
        {
            http::Response r = fixture.send(request);
            const auto pos = r.body.rfind('}');
            if (pos != std::string::npos)
            {
                r.body.insert(pos,
                              std::string(",\"customSourcesOnly\":") + (cs_only ? "true" : "false") +
                                  ",\"customSourcesRevision\":" + std::to_string(cs_rev));
            }
            return r;
        }
        if (request.path == "/api/v1/catalog" && cs_only)
            return json_reply(200, "[]");
        if (request.path == "/api/v1/custom-sources")
        {
            if (request.method == "POST")
            {
                if (request.body.find("\"settings\"") != std::string::npos)
                {
                    cs_only = request.body.find("true") != std::string::npos;
                    ++cs_rev;
                }
                else if (request.body.find("\"add-url\"") != std::string::npos)
                {
                    ++cs_rev;
                }
            }
            return json_reply(
                200,
                std::string(R"({"customSourcesOnly":)") + (cs_only ? "true" : "false") +
                    R"(,"revision":)" + std::to_string(cs_rev) +
                    R"(,"taskState":"done","taskMessage":"Added DemoSource.","busy":false,"sources":[{"id":"cs1","name":"DemoSource","kind":"gssource","version":"2.0.0","previousVersion":"1.0.0","url":"https://example.com/demo.gssource","origin":"url","enabled":true,"updatedRecently":true,"titleCount":1,"releaseCount":2,"error":""}]})");
        }
        if (request.path == "/api/v1/custom-sources/catalog")
        {
            return json_reply(
                200,
                R"([{"id":"cs-g1","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"DemoSource","sourceId":"custom:cs1","customSource":true,"customSourceId":"cs1","format":"PKG","version":"1.00","filename":"","sizeBytes":-1,"customReleaseCount":2}])");
        }
        if (request.path.rfind("/api/v1/custom-sources/game", 0) == 0)
        {
            return json_reply(
                200,
                R"({"id":"cs-g1","title":"Custom Game","releases":[{"id":"cs-r1","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"DemoSource","sourceId":"custom","customSource":true,"customSourceId":"cs1","format":"PKG","version":"1.00","filename":"game.pkg","label":"Base Game","packageKind":"game","sizeBytes":1073741824,"downloadMode":"direct","directAvailable":true,"browserAvailable":false},{"id":"cs-r2","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"Mega","sourceId":"custom","customSource":true,"customSourceId":"cs1","format":"Unknown","version":"1.00","filename":"","label":"Mega Mirror","packageKind":"game","sizeBytes":-1,"downloadMode":"external","externalUrl":"https://mega.nz/file/xyz","directAvailable":false,"browserAvailable":false}]})");
        }
        if (request.path == "/api/v1/custom-sources/download")
        {
            if (request.method == "POST")
                return json_reply(202, R"({"state":"checking","message":"Checking...","releaseId":"cs-r1","jobId":""})");
            ++dl_polls;
            if (dl_polls >= 2)
                return json_reply(200, R"({"state":"done","message":"Added to Downloads","releaseId":"cs-r1","jobId":"job-cs-1"})");
            return json_reply(200, R"({"state":"checking","message":"Checking...","releaseId":"cs-r1","jobId":""})");
        }
        return fixture.send(request);
    };

    Store store(transport);
    store.set_fast(true);
    store.want_settings(true);
    store.poll_once();
    store.tick();

    // Mixed mode: built-in games (13) + custom game (1) = 14.
    ASSERT_NE(store.state().game("cs-g1"), nullptr);
    EXPECT_EQ(store.state().games.size(), 14u);
    EXPECT_TRUE(store.state().custom_sources.known);
    EXPECT_TRUE(store.state().custom_sources.has_updated());

    // Toggle customSourcesOnly -> hides built-in games, keeps custom games.
    store.set_custom_sources_only(true);
    store.run_next_action();
    store.poll_once();
    store.tick();
    EXPECT_TRUE(store.state().system.custom_sources_only);
    EXPECT_EQ(store.state().games.size(), 1u);
    EXPECT_NE(store.state().game("cs-g1"), nullptr);

    // Load custom game options -> hydrates 2 releases onto cs-g1.
    store.load_custom_game("cs-g1");
    store.run_next_action();
    store.tick();
    const Game *hydrated = store.state().game("cs-g1");
    ASSERT_NE(hydrated, nullptr);
    ASSERT_EQ(hydrated->releases.size(), 2u);
    EXPECT_EQ(hydrated->releases[0].download_mode, "direct");
    EXPECT_TRUE(hydrated->releases[1].is_external());

    // Re-poll preserves hydrated releases until custom source mutates.
    store.poll_once();
    store.tick();
    ASSERT_EQ(store.state().game("cs-g1")->releases.size(), 2u);

    // Trigger custom download and verify async check resolves job_id.
    store.download_custom("cs-r1", "cs-g1", "usb0", false);
    store.run_next_action();
    store.tick();
    EXPECT_FALSE(store.action().busy);
    EXPECT_TRUE(store.action().error.empty());
    EXPECT_EQ(store.action().created_job, "job-cs-1");
}

struct TestAppHarness
{
    test::TestFonts fonts;
    host::Fixture backend{host::FixtureMode::normal};
    test::FakeSink sink;
    ScriptedTransport transport;
    Store store{transport};
    ArtCache art{backend, sink};
    Context context{fonts.type, fonts.fonts, store, art};
    App app{context};
    Feedback feedback;

    TestAppHarness()
    {
        transport.reply = [this](const http::Request &request) -> http::Response
        {
            if (request.path == "/api/v1/system")
            {
                http::Response r = backend.send(request);
                const auto pos = r.body.rfind('}');
                if (pos != std::string::npos)
                    r.body.insert(pos, R"(,"customSourcesOnly":false,"customSourcesRevision":3)");
                return r;
            }
            if (request.path == "/api/v1/custom-sources")
            {
                return json_reply(
                    200,
                    R"({"customSourcesOnly":false,"revision":3,"taskState":"idle","taskMessage":"","busy":false,"sources":[{"id":"cs1","name":"DemoSource","kind":"gssource","version":"2.0.0","previousVersion":"1.0.0","url":"https://example.com/demo.gssource","origin":"url","enabled":true,"updatedRecently":true,"titleCount":1,"releaseCount":2,"error":""}]})");
            }
            if (request.path == "/api/v1/custom-sources/files")
            {
                return json_reply(
                    200,
                    R"([{"storageId":"usb0","driveLabel":"USB drive","path":"demo-source.gssource","name":"demo-source.gssource","sizeBytes":65536}])");
            }
            if (request.path == "/api/v1/custom-sources/catalog")
            {
                return json_reply(
                    200,
                    R"([{"id":"cs-g1","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"DemoSource","sourceId":"custom:cs1","customSource":true,"customSourceId":"cs1","format":"PKG","version":"1.00","filename":"","sizeBytes":-1,"customReleaseCount":2}])");
            }
            if (request.path.rfind("/api/v1/custom-sources/game", 0) == 0)
            {
                return json_reply(
                    200,
                    R"json({"id":"cs-g1","title":"Custom Game","releases":[{"id":"cs-r1","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"DemoSource","sourceId":"custom","customSource":true,"customSourceId":"cs1","format":"PKG","version":"1.00","filename":"game.pkg","label":"Base Game","packageKind":"game","sizeBytes":-1,"downloadMode":"direct","directAvailable":true,"browserAvailable":false},{"id":"cs-r2","gameId":"cs-g1","titleId":"CUSA99999","platform":"ps4","title":"Custom Game","provider":"MediaFire","sourceId":"custom","customSource":true,"customSourceId":"cs1","format":"Unknown","version":"1.00","filename":"","label":"MediaFire Mirror","packageKind":"game","sizeBytes":-1,"archivePassword":"pw123","downloadMode":"external","externalUrl":"https://www.mediafire.com/file/xyz","sourcePageUrl":"https://example.com/page","directAvailable":false,"browserAvailable":false}]})json");
            }
            return backend.send(request);
        };
        context.today = "2026-12-02";
        context.app_version = "01.11";
        store.want_settings(true);
        store.poll_once();
        store.tick();
    }

    void frame(Direction nav = Direction::none, std::uint32_t press = 0)
    {
        InputFrame input;
        input.connected = true;
        input.nav = nav;
        input.pressed = press;
        feedback.clear();
        app.update(input, 1.0f / 60.0f, feedback);
        Frame drawn;
        app.draw(drawn);
        for (const auto &instance : drawn.scene.instances())
            ASSERT_TRUE(std::isfinite(instance.rect[0]) && std::isfinite(instance.rect[1]));
        for (const auto &instance : drawn.overlay.instances())
            ASSERT_TRUE(std::isfinite(instance.rect[0]) && std::isfinite(instance.rect[1]));
    }
};

TEST(CustomSourcesUi, RendersSettingsModalsAndCustomGameAcrossAllLooks)
{
    for (auto theme : {look::Interface::store, look::Interface::crossbar,
                       look::Interface::cinema, look::Interface::panorama})
    {
        SCOPED_TRACE(static_cast<int>(theme));
        look::load("");
        look::preview(theme);
        TestAppHarness h;

        h.app.open_settings(SettingsScreen::Section::sources, true);
        h.frame();
        h.frame(Direction::down);

        // Open Add by URL modal and render it cleanly.
        h.app.settings().open_custom_source_url("https://example.com/demo.gssource", "Demo");
        h.frame();
        h.frame(Direction::none, hui::action_bit(Action::back));

        // Open USB/storage file picker modal and scan files cleanly.
        h.app.settings().open_custom_source_files();
        h.store.run_next_action();
        h.store.tick();
        EXPECT_EQ(h.store.state().custom_source_files.size(), 1u);
        h.frame();
        h.frame(Direction::none, hui::action_bit(Action::back));

        // Open custom source game page -> hydrate full options -> draw page & sheets.
        h.app.open_game("cs-g1");
        h.store.run_next_action();
        h.store.tick();
        const Game *g = h.store.state().game("cs-g1");
        ASSERT_NE(g, nullptr);
        EXPECT_EQ(g->releases.size(), 2u);
        h.frame();
        h.frame(Direction::none, hui::action_bit(Action::confirm));
        h.frame();
    }
    look::load("");
}

} // namespace
} // namespace orbit
