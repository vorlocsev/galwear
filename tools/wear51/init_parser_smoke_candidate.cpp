// SPDX-License-Identifier: Apache-2.0
// GalWear: UNBUILT host-only synthetic service parser smoke candidate.
// AOSP system/core android-15.0.0_r22. This is not a factory image parser.
// Place this file in a disposable, exact-tag system/core/init source checkout.
// Append the following candidate module to THAT package's Android.bp:
// cc_test_host {
//     name: "galwear_init_parser_smoke",
//     defaults: ["init_host_defaults"],
//     srcs: ["init_parser_smoke_candidate.cpp"],
//     static_libs: ["libinit_host"],
//     visibility: ["//visibility:private"],
// }
// No visibility expansion, device module, or factory image modification.
// Build/link/test results are required before promotion. safe_to_flash=false.

#include <memory>
#include <string>

#include <android-base/file.h>
#include <gtest/gtest.h>

#include "parser.h"
#include "service_list.h"
#include "service_parser.h"

namespace android::init {
namespace {

// Only test-controlled literals are accepted. No CLI, no imports, no actions,
// no property injection, no service control, and no host/guest root traversal.
// Explicit numeric non-root UID avoids implicit-root policy and name lookup.
constexpr char kValid[] =
        "service galwear-smoke /galwear-synthetic/nonexistent\n"
        "    user 12345\n"
        "    class galwear-smoke\n"
        "    disabled\n"
        "    oneshot\n";

class SyntheticServiceParserTest : public ::testing::Test {
  protected:
    void SetUp() override {
        ASSERT_GE(file_.fd, 0);
        parser_.AddSectionParser("service",
                                 std::make_unique<ServiceParser>(&services_, nullptr));
    }

    void Parse(const std::string& rc) {
        ASSERT_TRUE(android::base::WriteStringToFd(rc, file_.fd));
        const auto result = parser_.ParseConfigFile(file_.path);
        ASSERT_TRUE(result.ok()) << result.error();
    }

    TemporaryFile file_;
    ServiceList services_;
    Parser parser_;
};

TEST_F(SyntheticServiceParserTest, RegistersWithoutStarting) {
    ASSERT_NO_FATAL_FAILURE(Parse(kValid));
    ASSERT_EQ(0u, parser_.parse_error_count());
    ASSERT_EQ(1u, services_.size());
    const auto* service = services_.FindService(std::string("galwear-smoke"));
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(1u, service->args().size());
    EXPECT_EQ("/galwear-synthetic/nonexistent", service->args().front());
    EXPECT_EQ(1u, service->classnames().count("galwear-smoke"));
    EXPECT_EQ(file_.path, service->filename());
    EXPECT_NE(0u, service->flags() & SVC_DISABLED);
    EXPECT_NE(0u, service->flags() & SVC_ONESHOT);
    EXPECT_EQ(0u, service->flags() & SVC_RUNNING);
    EXPECT_EQ(0, service->pid());
}

TEST_F(SyntheticServiceParserTest, MissingProgramIsRejected) {
    ASSERT_NO_FATAL_FAILURE(Parse("service galwear-smoke\n"));
    EXPECT_GT(parser_.parse_error_count(), 0u);
    EXPECT_EQ(0u, services_.size());
}

TEST_F(SyntheticServiceParserTest, DuplicateWithoutOverrideIsRejected) {
    ASSERT_NO_FATAL_FAILURE(Parse(std::string(kValid) + kValid));
    EXPECT_GT(parser_.parse_error_count(), 0u);
    EXPECT_EQ(1u, services_.size());
}

TEST_F(SyntheticServiceParserTest, ExplicitOverrideReplacesDefinition) {
    ASSERT_NO_FATAL_FAILURE(Parse(
            std::string(kValid) +
            "service galwear-smoke /galwear-synthetic/replacement\n"
            "    user 12345\n"
            "    override\n"
            "    disabled\n"));
    ASSERT_EQ(0u, parser_.parse_error_count());
    ASSERT_EQ(1u, services_.size());
    const auto* service = services_.FindService(std::string("galwear-smoke"));
    ASSERT_NE(nullptr, service);
    ASSERT_EQ(1u, service->args().size());
    EXPECT_EQ("/galwear-synthetic/replacement", service->args().front());
    EXPECT_TRUE(service->is_override());
    EXPECT_EQ(0, service->pid());
}

}  // namespace
}  // namespace android::init
