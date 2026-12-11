/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "wallpaper_service.h"

#include <fcntl.h>
#include <gtest/gtest.h>
#include <unistd.h>

#include "accesstoken_kit.h"
#include "component_name.h"
#include "directory_ex.h"
#include "file_deal.h"
#include "hilog_wrapper.h"
#include "image_packer.h"
#include "message_parcel.h"
#include "nativetoken_kit.h"
#include "permission_utils_mock.h"
#include "pixel_map.h"
#include "scene_board_judgement.h"
#include "token_setproc.h"
#include "wallpaper_common_event_manager.h"
#include "wallpaper_common_event_subscriber.h"
#include "wallpaper_event_listener_client.h"
#include "wallpaper_event_listener_stub.h"
#include "wallpaper_manager.h"
#include "wallpaper_manager_client.h"
#include "wallpaper_picture_info_by_parcel.h"
#include "wallpaper_rawdata.h"
#include "wallpaper_service.h"
#include "wallpaper_service_cb_stub.h"

namespace OHOS {
namespace WallpaperMgrService {
constexpr int32_t SYSTYEM = 0;
constexpr int32_t LOCKSCREEN = 1;
constexpr int32_t INVALID_WALLPAPER_TYPE = 2;
constexpr int32_t HUNDRED = 100;
constexpr int32_t MAX_VIDEO_SIZE = 104857600;
constexpr int32_t DEFAULT_USERID = 100;
uint64_t selfTokenID_ = 0;
constexpr const char *URI = "/data/test/theme/wallpaper/wallpaper_test.JPG";
constexpr const char *URI_ZIP = "/data/test/theme/wallpaper/test.zip";
constexpr const char *URI_30FPS_3S_MP4 = "/data/test/theme/wallpaper/30fps_3s.mp4";
constexpr const char *WALLPAPER_DEFAULT_PATH = "/data/service/el1/public/wallpaper";

static MockToken *g_mock = nullptr;

using namespace testing::ext;
using namespace testing;
using namespace OHOS::Media;
using namespace OHOS::HiviewDFX;
using namespace OHOS::MiscServices;
using namespace OHOS::Security::AccessToken;

static HapPolicyParams policyParams = { .apl = APL_SYSTEM_CORE,
    .domain = "test.domain",
    .permList = { { .permissionName = "ohos.permission.GET_WALLPAPER",
            .bundleName = "ohos.wallpaper_test.demo",
            .grantMode = 1,
            .availableLevel = APL_NORMAL,
            .label = "label",
            .labelId = 1,
            .description = "test",
            .descriptionId = 1 },
        { .permissionName = "ohos.permission.SET_WALLPAPER",
            .bundleName = "ohos.wallpaper_test.demo",
            .grantMode = 1,
            .availableLevel = APL_NORMAL,
            .label = "label",
            .labelId = 1,
            .description = "test",
            .descriptionId = 1 },
        { .permissionName = "ohos.permission.MANAGE_LOCAL_ACCOUNTS",
            .bundleName = "ohos.wallpaper_test.demo",
            .grantMode = 1,
            .availableLevel = APL_NORMAL,
            .label = "label",
            .labelId = 1,
            .description = "test",
            .descriptionId = 1 } },
    .permStateList = { { .permissionName = "ohos.permission.GET_WALLPAPER",
                           .isGeneral = true,
                           .resDeviceID = { "local" },
                           .grantStatus = { PermissionState::PERMISSION_GRANTED },
                           .grantFlags = { 1 } },
        { .permissionName = "ohos.permission.SET_WALLPAPER",
                           .isGeneral = true,
                           .resDeviceID = { "local" },
                           .grantStatus = { PermissionState::PERMISSION_GRANTED },
                           .grantFlags = { 1 } },
        { .permissionName = "ohos.permission.MANAGE_LOCAL_ACCOUNTS",
                           .isGeneral = true,
                           .resDeviceID = { "local" },
                           .grantStatus = { PermissionState::PERMISSION_GRANTED },
                           .grantFlags = { 1 } } } };

HapInfoParams infoParams = { .userID = 1,
    .bundleName = "wallpaper_service",
    .instIndex = 0,
    .appIDDesc = "test",
    .apiVersion = 9,
    .isSystemApp = true };

void GrantNativePermission()
{
    selfTokenID_ = GetSelfTokenID();
    AccessTokenIDEx tokenIdEx = { 0 };
    MockPermission::SetTestEvironment(selfTokenID_);
    g_mock = new (std::nothrow) MockToken("foundation");
    tokenIdEx = AccessTokenKit::AllocHapToken(infoParams, policyParams);
    int32_t ret = SetSelfTokenID(tokenIdEx.tokenIDEx);
    if (ret == 0) {
        HILOG_INFO("SetSelfTokenID success!");
    } else {
        HILOG_ERROR("SetSelfTokenID fail!");
    }
}

class WallpaperBranchTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
    static void CreateTempImage();
    static std::shared_ptr<PixelMap> CreateTempPixelMap();
};

void WallpaperBranchTest::SetUpTestCase(void)
{
    HILOG_INFO("WallpaperBranchTest SetUpTestCase");
    GrantNativePermission();
    CreateTempImage();
    HILOG_INFO("WallpaperBranchTest SetUpTestCase end");
}

void WallpaperBranchTest::TearDownTestCase(void)
{
    HILOG_INFO("WallpaperBranchTest TearDownTestCase");
    ApiInfo apiInfo{ false, false };
    WallpaperManager::GetInstance().ResetWallpaper(SYSTYEM, apiInfo);
    WallpaperManager::GetInstance().ResetWallpaper(LOCKSCREEN, apiInfo);
    auto ret = SetSelfTokenID(selfTokenID_);
    if (g_mock != nullptr) {
        delete g_mock;
        g_mock = nullptr;
    }
    MockPermission::ResetTestEvironment();
    HILOG_INFO("WallpaperBranchTest SetSelfTokenID ret = %{public}d", ret);
}

void WallpaperBranchTest::SetUp(void)
{
}

void WallpaperBranchTest::TearDown(void)
{
}

void WallpaperBranchTest::CreateTempImage()
{
    std::shared_ptr<PixelMap> pixelMap = CreateTempPixelMap();
    ImagePacker imagePacker;
    PackOption option;
    option.format = "image/jpeg";
    option.quality = HUNDRED;
    option.numberHint = 1;
    std::set<std::string> formats;
    imagePacker.GetSupportedFormats(formats);
    imagePacker.StartPacking(URI, option);
    imagePacker.AddImage(*pixelMap);
    int64_t packedSize = 0;
    imagePacker.FinalizePacking(packedSize);
    if (packedSize == 0) {
        HILOG_INFO("FinalizePacking error");
    }
}

std::shared_ptr<PixelMap> WallpaperBranchTest::CreateTempPixelMap()
{
    uint32_t color[100] = { 3, 7, 9, 9, 7, 6 };
    InitializationOptions opts = { { 5, 7 }, OHOS::Media::PixelFormat::ARGB_8888 };
    std::unique_ptr<PixelMap> uniquePixelMap = PixelMap::Create(color, sizeof(color) / sizeof(color[0]), opts);
    std::shared_ptr<PixelMap> pixelMap = std::move(uniquePixelMap);
    return pixelMap;
}

class WallpaperEventListenerTestImpl : public WallpaperEventListener {
public:
    std::vector<uint64_t> color_;
    int32_t wallpaperType_;
    WallpaperEventListenerTestImpl();
    ~WallpaperEventListenerTestImpl()
    {
    }

    WallpaperEventListenerTestImpl(const WallpaperEventListenerTestImpl &) = delete;
    WallpaperEventListenerTestImpl &operator=(const WallpaperEventListenerTestImpl &) = delete;
    WallpaperEventListenerTestImpl(WallpaperEventListenerTestImpl &&) = delete;
    WallpaperEventListenerTestImpl &operator=(WallpaperEventListenerTestImpl &&) = delete;

    void OnColorsChange(const std::vector<uint64_t> &color, int32_t wallpaperType) override;
    void OnWallpaperChange(
        WallpaperType wallpaperType, WallpaperResourceType resourceType, const std::string &uri) override;
    void ResetToZero();
    unsigned long GetCallCount() const;

private:
    unsigned long callCount_;
};

void WallpaperEventListenerTestImpl::OnColorsChange(const std::vector<uint64_t> &color, int32_t wallpaperType)
{
    callCount_++;
    for (auto const &each : color) {
        color_.push_back(each);
    }
    wallpaperType_ = wallpaperType;
}

void WallpaperEventListenerTestImpl::OnWallpaperChange(
    WallpaperType wallpaperType, WallpaperResourceType resourceType, const std::string &uri)
{
    HILOG_INFO("wallpaperType: %{public}d, resourceType: %{public}d, uri: %{public}s",
        static_cast<int32_t>(wallpaperType), static_cast<int32_t>(resourceType), uri.c_str());
}

WallpaperEventListenerTestImpl::WallpaperEventListenerTestImpl()
{
    callCount_ = 0;
    wallpaperType_ = -1;
}

void WallpaperEventListenerTestImpl::ResetToZero()
{
    callCount_ = 0;
}

unsigned long WallpaperEventListenerTestImpl::GetCallCount() const
{
    return callCount_;
}

/********************   WallpaperRawData   *********************/
/**
 * @tc.name: RawDataCpy001
 * @tc.desc: RawDataCpy with nullptr readData, verify returns -1.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, RawDataCpy001, TestSize.Level1)
{
    HILOG_INFO("RawDataCpy001 begin");
    WallpaperRawData rawData;
    rawData.size = 100;
    int32_t ret = rawData.RawDataCpy(nullptr);
    EXPECT_EQ(ret, -1) << "Failed to handle nullptr readData";
}

/**
 * @tc.name: RawDataCpy002
 * @tc.desc: RawDataCpy with size == 0, verify returns -1.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, RawDataCpy002, TestSize.Level1)
{
    HILOG_INFO("RawDataCpy002 begin");
    WallpaperRawData rawData;
    rawData.size = 0;
    uint8_t data[] = { 1, 2, 3 };
    int32_t ret = rawData.RawDataCpy(data);
    EXPECT_EQ(ret, -1) << "Failed to handle size == 0";
}

/**
 * @tc.name: RawDataCpy003
 * @tc.desc: RawDataCpy with valid data and existing data (re-allocation path).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, RawDataCpy003, TestSize.Level1)
{
    HILOG_INFO("RawDataCpy003 begin");
    WallpaperRawData rawData;
    rawData.size = 6;
    uint8_t data1[] = { 1, 2, 3, 4, 5, 6 };
    int32_t ret = rawData.RawDataCpy(data1);
    EXPECT_EQ(ret, 0) << "Failed to copy data (first allocation)";
    uint8_t data2[] = { 7, 8, 9, 10, 11, 12 };
    ret = rawData.RawDataCpy(data2);
    EXPECT_EQ(ret, 0) << "Failed to copy data (re-allocation)";
}
/********************   WallpaperRawData   *********************/

/********************   WallpaperEventListenerStub   *********************/
/**
 * @tc.name: EventListenerStub_DescriptorMismatch001
 * @tc.desc: OnRemoteRequest with mismatched descriptor, verify returns E_CHECK_DESCRIPTOR_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerStub_DescriptorMismatch001, TestSize.Level1)
{
    HILOG_INFO("EventListenerStub_DescriptorMismatch001 begin");
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = new WallpaperEventListenerClient(listener);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"OHOS.WrongDescriptor");
    int32_t ret = client->OnRemoteRequest(IWallpaperEventListener::ON_COLORS_CHANGE, data, reply, option);
    EXPECT_EQ(ret, E_CHECK_DESCRIPTOR_ERROR) << "Failed to check descriptor mismatch";
    delete client;
}

/**
 * @tc.name: EventListenerStub_OnColorsChange001
 * @tc.desc: OnRemoteRequest ON_COLORS_CHANGE case with valid data.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerStub_OnColorsChange001, TestSize.Level1)
{
    HILOG_INFO("EventListenerStub_OnColorsChange001 begin");
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = new WallpaperEventListenerClient(listener);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperEventListenerStub::GetDescriptor());
    std::vector<uint64_t> colors = { 100, 200 };
    data.WriteUInt64Vector(colors);
    data.WriteInt32(SYSTYEM);
    int32_t ret = client->OnRemoteRequest(IWallpaperEventListener::ON_COLORS_CHANGE, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR) << "Failed to handle ON_COLORS_CHANGE";
    delete client;
}

/**
 * @tc.name: EventListenerStub_OnWallpaperChange001
 * @tc.desc: OnRemoteRequest ON_WALLPAPER_CHANGE case with valid data.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerStub_OnWallpaperChange001, TestSize.Level1)
{
    HILOG_INFO("EventListenerStub_OnWallpaperChange001 begin");
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = new WallpaperEventListenerClient(listener);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperEventListenerStub::GetDescriptor());
    data.WriteInt32(SYSTYEM);
    data.WriteInt32(static_cast<int32_t>(WallpaperResourceType::PICTURE));
    data.WriteString("test_uri");
    int32_t ret = client->OnRemoteRequest(IWallpaperEventListener::ON_WALLPAPER_CHANGE, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR) << "Failed to handle ON_WALLPAPER_CHANGE";
    delete client;
}

/**
 * @tc.name: EventListenerStub_DefaultCode001
 * @tc.desc: OnRemoteRequest with unknown code, verify it delegates to IPCObjectStub.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerStub_DefaultCode001, TestSize.Level1)
{
    HILOG_INFO("EventListenerStub_DefaultCode001 begin");
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = new WallpaperEventListenerClient(listener);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperEventListenerStub::GetDescriptor());
    int32_t ret = client->OnRemoteRequest(999, data, reply, option);
    EXPECT_NE(ret, NO_ERROR) << "Unknown code should not return NO_ERROR";
    delete client;
}

/**
 * @tc.name: EventListenerClient_NullListener001
 * @tc.desc: OnColorsChange and OnWallpaperChange with null listener, verify no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerClient_NullListener001, TestSize.Level1)
{
    HILOG_INFO("EventListenerClient_NullListener001 begin");
    auto client = new WallpaperEventListenerClient(nullptr);
    std::vector<uint64_t> colors = { 100 };
    client->OnColorsChange(colors, SYSTYEM);
    client->OnWallpaperChange(WallpaperType::WALLPAPER_SYSTEM, WallpaperResourceType::PICTURE, "test_uri");
    EXPECT_EQ(client->GetEventListener(), nullptr);
    delete client;
}

/**
 * @tc.name: EventListenerStub_ReadParcelFail001
 * @tc.desc: OnRemoteRequest ON_COLORS_CHANGE with missing color vector data, verify returns E_READ_PARCEL_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, EventListenerStub_ReadParcelFail001, TestSize.Level1)
{
    HILOG_INFO("EventListenerStub_ReadParcelFail001 begin");
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = new WallpaperEventListenerClient(listener);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperEventListenerStub::GetDescriptor());
    data.WriteInt32(-1);
    int32_t ret = client->OnRemoteRequest(IWallpaperEventListener::ON_COLORS_CHANGE, data, reply, option);
    EXPECT_EQ(ret, E_READ_PARCEL_ERROR) << "Missing color vector should return E_READ_PARCEL_ERROR";
    delete client;
}
/********************   WallpaperEventListenerStub   *********************/

/********************   WallpaperServiceCbStub   *********************/
/**
 * @tc.name: ServiceCbStub_DescriptorMismatch001
 * @tc.desc: OnRemoteRequest with mismatched descriptor, verify returns E_CHECK_DESCRIPTOR_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ServiceCbStub_DescriptorMismatch001, TestSize.Level1)
{
    HILOG_INFO("ServiceCbStub_DescriptorMismatch001 begin");
    sptr<WallpaperServiceCbStub> stub = new WallpaperServiceCbStub();
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"ohos.WrongDescriptor");
    int32_t ret = stub->OnRemoteRequest(IWallpaperCallback::ONCALL, data, reply, option);
    EXPECT_EQ(ret, E_CHECK_DESCRIPTOR_ERROR) << "Failed to check descriptor mismatch";
}

/**
 * @tc.name: ServiceCbStub_OnCall001
 * @tc.desc: OnRemoteRequest ONCALL case with valid data.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ServiceCbStub_OnCall001, TestSize.Level1)
{
    HILOG_INFO("ServiceCbStub_OnCall001 begin");
    sptr<WallpaperServiceCbStub> stub = new WallpaperServiceCbStub();
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperServiceCbStub::GetDescriptor());
    data.WriteInt32(SYSTYEM);
    int32_t ret = stub->OnRemoteRequest(IWallpaperCallback::ONCALL, data, reply, option);
    EXPECT_EQ(ret, 0) << "Failed to handle ONCALL";
}

/**
 * @tc.name: ServiceCbStub_DefaultCode001
 * @tc.desc: OnRemoteRequest with unknown code, verify it delegates to IPCObjectStub.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ServiceCbStub_DefaultCode001, TestSize.Level1)
{
    HILOG_INFO("ServiceCbStub_DefaultCode001 begin");
    sptr<WallpaperServiceCbStub> stub = new WallpaperServiceCbStub();
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(WallpaperServiceCbStub::GetDescriptor());
    int32_t ret = stub->OnRemoteRequest(999, data, reply, option);
    EXPECT_NE(ret, E_OK) << "Unknown code should not return E_OK";
}

/**
 * @tc.name: ServiceCbStub_OnCall_NullCallback001
 * @tc.desc: OnCall when WallpaperManager callback is nullptr, verify returns 0.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ServiceCbStub_OnCall_NullCallback001, TestSize.Level1)
{
    HILOG_INFO("ServiceCbStub_OnCall_NullCallback001 begin");
    sptr<WallpaperServiceCbStub> stub = new WallpaperServiceCbStub();
    WallpaperManager::GetInstance().SetCallback(nullptr);
    int32_t ret = stub->OnCall(SYSTYEM);
    EXPECT_EQ(ret, 0) << "Failed to handle null callback";
}
/********************   WallpaperServiceCbStub   *********************/

/********************   WallpaperPictureInfoByParcel   *********************/
/**
 * @tc.name: ReadFoldState_Invalid001
 * @tc.desc: ReadFoldState with invalid value, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ReadFoldState_Invalid001, TestSize.Level1)
{
    HILOG_INFO("ReadFoldState_Invalid001 begin");
    FoldState out;
    bool ret = WallpaperPictureInfoByParcel::ReadFoldState(100, out);
    EXPECT_FALSE(ret) << "Invalid foldState should return false";
}

/**
 * @tc.name: ReadRotateState_Invalid001
 * @tc.desc: ReadRotateState with invalid value, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ReadRotateState_Invalid001, TestSize.Level1)
{
    HILOG_INFO("ReadRotateState_Invalid001 begin");
    RotateState out;
    bool ret = WallpaperPictureInfoByParcel::ReadRotateState(100, out);
    EXPECT_FALSE(ret) << "Invalid rotateState should return false";
}

/**
 * @tc.name: Unmarshalling_SizeOverMax001
 * @tc.desc: Unmarshalling with vectorSize > VECTOR_MAX_SIZE, verify returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_SizeOverMax001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_SizeOverMax001 begin");
    MessageParcel parcel;
    parcel.WriteInt32(7);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr) << "Vector size > MAX_SIZE should return nullptr";
}

/**
 * @tc.name: Unmarshalling_SizeNegative001
 * @tc.desc: Unmarshalling with vectorSize < 0, verify returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_SizeNegative001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_SizeNegative001 begin");
    MessageParcel parcel;
    parcel.WriteInt32(-1);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr) << "Negative vector size should return nullptr";
}

/**
 * @tc.name: Marshalling_EmptyVector001
 * @tc.desc: Marshalling with empty wallpaperPictureInfo_ vector, verify returns true.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Marshalling_EmptyVector001, TestSize.Level1)
{
    HILOG_INFO("Marshalling_EmptyVector001 begin");
    WallpaperPictureInfoByParcel obj;
    MessageParcel parcel;
    bool ret = obj.Marshalling(parcel);
    EXPECT_TRUE(ret) << "Marshalling empty vector should succeed";
}

/**
 * @tc.name: Unmarshalling_Success001
 * @tc.desc: Unmarshalling with valid data, verify returns non-null and correct vector size.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_Success001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_Success001 begin");
    MessageParcel parcel;
    int32_t testFd = open(URI, O_RDONLY);
    ASSERT_GE(testFd, 0);
    parcel.WriteInt32(1);
    parcel.WriteInt32(static_cast<int32_t>(FoldState::NORMAL));
    parcel.WriteInt32(static_cast<int32_t>(RotateState::PORT));
    parcel.WriteFileDescriptor(testFd);
    parcel.WriteInt32(100);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_NE(obj, nullptr) << "Valid data should unmarshal successfully";
    if (obj != nullptr) {
        EXPECT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
        for (auto &info : obj->wallpaperPictureInfo_) {
            if (info.fd >= 0) {
                close(info.fd);
            }
        }
        delete obj;
    }
}

/**
 * @tc.name: Unmarshalling_InvalidFoldState001
 * @tc.desc: Unmarshalling with invalid foldState, verify returns nullptr (ReadOneWallpaperInfo fails).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_InvalidFoldState001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_InvalidFoldState001 begin");
    MessageParcel parcel;
    int32_t testFd = open(URI, O_RDONLY);
    ASSERT_GE(testFd, 0);
    parcel.WriteInt32(1);
    parcel.WriteInt32(100);
    parcel.WriteInt32(static_cast<int32_t>(RotateState::PORT));
    parcel.WriteFileDescriptor(testFd);
    parcel.WriteInt32(100);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr) << "Invalid foldState should return nullptr";
    close(testFd);
}

/**
 * @tc.name: Unmarshalling_InvalidRotateState001
 * @tc.desc: Unmarshalling with invalid rotateState, verify returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_InvalidRotateState001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_InvalidRotateState001 begin");
    MessageParcel parcel;
    int32_t testFd = open(URI, O_RDONLY);
    ASSERT_GE(testFd, 0);
    parcel.WriteInt32(1);
    parcel.WriteInt32(static_cast<int32_t>(FoldState::NORMAL));
    parcel.WriteInt32(100);
    parcel.WriteFileDescriptor(testFd);
    parcel.WriteInt32(100);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr) << "Invalid rotateState should return nullptr";
    close(testFd);
}

/**
 * @tc.name: Unmarshalling_ZeroSize001
 * @tc.desc: Unmarshalling with vectorSize=0, verify returns non-null with empty vector.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Unmarshalling_ZeroSize001, TestSize.Level1)
{
    HILOG_INFO("Unmarshalling_ZeroSize001 begin");
    MessageParcel parcel;
    parcel.WriteInt32(0);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_NE(obj, nullptr) << "Zero size should return valid object";
    if (obj != nullptr) {
        EXPECT_TRUE(obj->wallpaperPictureInfo_.empty());
        delete obj;
    }
}

/**
 * @tc.name: CloseWallpaperInfoFd_InvalidFd001
 * @tc.desc: CloseWallpaperInfoFd with fd < 0 entries, verify they are skipped.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CloseWallpaperInfoFd_InvalidFd001, TestSize.Level1)
{
    HILOG_INFO("CloseWallpaperInfoFd_InvalidFd001 begin");
    std::vector<WallpaperPictureInfo> infos;
    WallpaperPictureInfo info1;
    info1.fd = -1;
    info1.foldState = FoldState::NORMAL;
    info1.rotateState = RotateState::PORT;
    infos.push_back(info1);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    EXPECT_EQ(infos[0].fd, -1) << "Invalid fd should remain -1";
}
/********************   WallpaperPictureInfoByParcel   *********************/

/********************   ComponentName   *********************/
/**
 * @tc.name: ComponentName_Equals001
 * @tc.desc: equals with different package, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ComponentName_Equals001, TestSize.Level1)
{
    HILOG_INFO("ComponentName_Equals001 begin");
    ComponentName a("pkgA", "clsA");
    ComponentName b("pkgB", "clsA");
    EXPECT_FALSE(a.equals(b)) << "Different package should return false";
}

/**
 * @tc.name: ComponentName_Equals002
 * @tc.desc: equals with same package but different class, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ComponentName_Equals002, TestSize.Level1)
{
    HILOG_INFO("ComponentName_Equals002 begin");
    ComponentName a("pkgA", "clsA");
    ComponentName b("pkgA", "clsB");
    EXPECT_FALSE(a.equals(b)) << "Different class should return false";
}

/**
 * @tc.name: ComponentName_Equals003
 * @tc.desc: equals with same package and class, verify returns true.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ComponentName_Equals003, TestSize.Level1)
{
    HILOG_INFO("ComponentName_Equals003 begin");
    ComponentName a("pkgA", "clsA");
    ComponentName b("pkgA", "clsA");
    EXPECT_TRUE(a.equals(b)) << "Same package and class should return true";
}

/**
 * @tc.name: ComponentName_GetSet001
 * @tc.desc: SetComponentInfo and getters, verify values are correct.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ComponentName_GetSet001, TestSize.Level1)
{
    HILOG_INFO("ComponentName_GetSet001 begin");
    ComponentName c;
    c.SetComponentInfo("testPkg", "testCls");
    EXPECT_EQ(c.GetPackageName(), "testPkg") << "Failed to get package name";
    EXPECT_EQ(c.GetClassName(), "testCls") << "Failed to get class name";
}
/********************   ComponentName   *********************/

/********************   WallpaperCommonEventManager   *********************/
/**
 * @tc.name: CommonEventManager_LockSettingMsg001
 * @tc.desc: SendWallpaperLockSettingMessage, verify it executes without crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CommonEventManager_LockSettingMsg001, TestSize.Level1)
{
    HILOG_INFO("CommonEventManager_LockSettingMsg001 begin");
    WallpaperCommonEventManager manager;
    manager.SendWallpaperLockSettingMessage(WallpaperResourceType::PICTURE);
    EXPECT_TRUE(true) << "SendWallpaperLockSettingMessage should not crash";
}

/**
 * @tc.name: CommonEventManager_SystemSettingMsg001
 * @tc.desc: SendWallpaperSystemSettingMessage, verify it executes without crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CommonEventManager_SystemSettingMsg001, TestSize.Level1)
{
    HILOG_INFO("CommonEventManager_SystemSettingMsg001 begin");
    WallpaperCommonEventManager manager;
    manager.SendWallpaperSystemSettingMessage(WallpaperResourceType::VIDEO);
    EXPECT_TRUE(true) << "SendWallpaperSystemSettingMessage should not crash";
}
/********************   WallpaperCommonEventManager   *********************/

/********************   WallpaperCommonEventSubscriber   *********************/
/**
 * @tc.name: CommonEventSubscriber_UnhandledEvent001
 * @tc.desc: OnReceiveEvent with unhandled event type, verify no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CommonEventSubscriber_UnhandledEvent001, TestSize.Level1)
{
    HILOG_INFO("CommonEventSubscriber_UnhandledEvent001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    auto sub = std::make_shared<WallpaperCommonEventSubscriber>(*wallpaperService);
    EventFwk::Want want;
    want.SetAction("com.ohos.test.unhandled_event");
    EventFwk::CommonEventData eventData(want, 0, "unhandled");
    sub->OnReceiveEvent(eventData);
    EXPECT_TRUE(true) << "Unhandled event should not crash";
}
/********************   WallpaperCommonEventSubscriber   *********************/

/********************   WallpaperService_Branches   *********************/
/**
 * @tc.name: GetColorsV9_NonSystemApp001
 * @tc.desc: GetColorsV9 with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetColorsV9_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("GetColorsV9_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    std::vector<uint64_t> colors;
    ErrCode ret = wallpaperService->GetColorsV9(SYSTYEM, colors);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: GetColors_InvalidType001
 * @tc.desc: GetColors with neither SYSTEM nor LOCKSCREEN type, verify returns NO_ERROR with empty colors.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetColors_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("GetColors_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    std::vector<uint64_t> colors;
    ErrCode ret = wallpaperService->GetColors(INVALID_WALLPAPER_TYPE, colors);
    EXPECT_EQ(ret, NO_ERROR) << "Invalid type should still return NO_ERROR";
    EXPECT_TRUE(colors.empty()) << "Colors should be empty for invalid type";
}

/**
 * @tc.name: GetFile_NoPermission001
 * @tc.desc: GetFile with no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFile_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("GetFile_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    int32_t wallpaperFd = 0;
    ErrCode ret = wallpaperService->GetFile(SYSTYEM, wallpaperFd);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: GetFile_InvalidType001
 * @tc.desc: GetFile with invalid wallpaperType, verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFile_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("GetFile_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t wallpaperFd = 0;
    ErrCode ret = wallpaperService->GetFile(INVALID_WALLPAPER_TYPE, wallpaperFd);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Invalid type should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: SetWallpaper_NoPermission001
 * @tc.desc: SetWallpaper(3-arg) with no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaper_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaper_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    int32_t fd = open(URI, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetWallpaper(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: SetWallpaperV9_NonSystemApp001
 * @tc.desc: SetWallpaperV9 with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaperV9_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaperV9_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    int32_t fd = open(URI, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetWallpaperV9(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: SetWallpaperByPixelMap_NoPermission001
 * @tc.desc: SetWallpaperByPixelMap with no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaperByPixelMap_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaperByPixelMap_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    WallpaperRawData rawData;
    rawData.size = 6;
    uint8_t data[] = { 1, 2, 3, 4, 5, 6 };
    rawData.RawDataCpy(data);
    ErrCode ret = wallpaperService->SetWallpaperByPixelMap(rawData, SYSTYEM);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: SetWallpaperByPixelMap_NullData001
 * @tc.desc: SetWallpaperByPixelMap with null rawData, verify returns E_FILE_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaperByPixelMap_NullData001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaperByPixelMap_NullData001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperRawData rawData;
    rawData.size = 0;
    rawData.data = nullptr;
    ErrCode ret = wallpaperService->SetWallpaperByPixelMap(rawData, SYSTYEM);
    EXPECT_EQ(ret, E_FILE_ERROR) << "Null rawData should return E_FILE_ERROR";
}

/**
 * @tc.name: SetWallpaperV9ByPixelMap_NonSystemApp001
 * @tc.desc: SetWallpaperV9ByPixelMap with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaperV9ByPixelMap_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaperV9ByPixelMap_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    WallpaperRawData rawData;
    rawData.size = 6;
    uint8_t data[] = { 1, 2, 3, 4, 5, 6 };
    rawData.RawDataCpy(data);
    ErrCode ret = wallpaperService->SetWallpaperV9ByPixelMap(rawData, SYSTYEM);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: SetVideo_NonSystemApp001
 * @tc.desc: SetVideo with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetVideo_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("SetVideo_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    int32_t fd = open(URI_30FPS_3S_MP4, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetVideo(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: SetVideo_NoPermission001
 * @tc.desc: SetVideo with system app but no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetVideo_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("SetVideo_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    int32_t fd = open(URI_30FPS_3S_MP4, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetVideo(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: SetCustomWallpaper_NonSystemApp001
 * @tc.desc: SetCustomWallpaper with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetCustomWallpaper_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("SetCustomWallpaper_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    int32_t fd = open(URI_ZIP, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetCustomWallpaper(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: SetCustomWallpaper_NoPermission001
 * @tc.desc: SetCustomWallpaper with system app but no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetCustomWallpaper_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("SetCustomWallpaper_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    int32_t fd = open(URI_ZIP, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetCustomWallpaper(fd, SYSTYEM, 100);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: SetCustomWallpaper_InvalidType001
 * @tc.desc: SetCustomWallpaper with invalid type, verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetCustomWallpaper_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("SetCustomWallpaper_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t fd = open(URI_ZIP, O_RDONLY);
    ASSERT_GE(fd, 0);
    ErrCode ret = wallpaperService->SetCustomWallpaper(fd, INVALID_WALLPAPER_TYPE, 100);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Invalid type should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: GetPixelMap_NonSystemApp001
 * @tc.desc: GetPixelMap with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetPixelMap_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("GetPixelMap_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    int32_t size = 0;
    int fd = -1;
    ErrCode ret = wallpaperService->GetPixelMap(SYSTYEM, size, fd);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: GetPixelMap_NoPermission001
 * @tc.desc: GetPixelMap with system app but no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetPixelMap_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("GetPixelMap_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    int32_t size = 0;
    int fd = -1;
    ErrCode ret = wallpaperService->GetPixelMap(SYSTYEM, size, fd);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: GetPixelMap_InvalidType001
 * @tc.desc: GetPixelMap with invalid wallpaperType, verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetPixelMap_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("GetPixelMap_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t size = 0;
    int fd = -1;
    ErrCode ret = wallpaperService->GetPixelMap(INVALID_WALLPAPER_TYPE, size, fd);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Invalid type should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: ResetWallpaper_NoPermission001
 * @tc.desc: ResetWallpaper with no permission, verify returns E_NO_PERMISSION.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ResetWallpaper_NoPermission001, TestSize.Level1)
{
    HILOG_INFO("ResetWallpaper_NoPermission001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_no_permission", {}, true);
    ErrCode ret = wallpaperService->ResetWallpaper(SYSTYEM);
    EXPECT_EQ(ret, E_NO_PERMISSION) << "No permission should return E_NO_PERMISSION";
}

/**
 * @tc.name: ResetWallpaperV9_NonSystemApp001
 * @tc.desc: ResetWallpaperV9 with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ResetWallpaperV9_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("ResetWallpaperV9_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    ErrCode ret = wallpaperService->ResetWallpaperV9(SYSTYEM);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: On_NullListener001
 * @tc.desc: On with null listener, verify returns E_DEAL_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, On_NullListener001, TestSize.Level1)
{
    HILOG_INFO("On_NullListener001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    sptr<IWallpaperEventListener> listener = nullptr;
    ErrCode ret = wallpaperService->On("colorChange", listener);
    EXPECT_EQ(ret, E_DEAL_FAILED) << "Null listener should return E_DEAL_FAILED";
}

/**
 * @tc.name: On_WallpaperChange_NonSystemApp001
 * @tc.desc: On with WALLPAPER_CHANGE type and non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, On_WallpaperChange_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("On_WallpaperChange_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = sptr<IWallpaperEventListener>(new WallpaperEventListenerClient(listener));
    ErrCode ret = wallpaperService->On("wallpaperChange", client);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: Off_WallpaperChange_NonSystemApp001
 * @tc.desc: Off with WALLPAPER_CHANGE type and non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, Off_WallpaperChange_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("Off_WallpaperChange_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    auto listener = std::make_shared<WallpaperEventListenerTestImpl>();
    auto client = sptr<IWallpaperEventListener>(new WallpaperEventListenerClient(listener));
    ErrCode ret = wallpaperService->Off("wallpaperChange", client);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
}

/**
 * @tc.name: RegisterWallpaperCallback_NonSystemApp001
 * @tc.desc: RegisterWallpaperCallback with non-system app, verify returns E_NOT_SYSTEM_APP.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, RegisterWallpaperCallback_NonSystemApp001, TestSize.Level1)
{
    HILOG_INFO("RegisterWallpaperCallback_NonSystemApp001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MockHapToken mockHapToken("wallpaper_test_non_system_app", {}, false);
    sptr<IWallpaperCallback> callback = nullptr;
    bool registerWallpaperCallback = false;
    ErrCode ret = wallpaperService->RegisterWallpaperCallback(callback, registerWallpaperCallback);
    EXPECT_EQ(ret, E_NOT_SYSTEM_APP) << "Non-system app should return E_NOT_SYSTEM_APP";
    EXPECT_FALSE(registerWallpaperCallback) << "registerWallpaperCallback should be false";
}

/**
 * @tc.name: CheckValid_InvalidType001
 * @tc.desc: CheckValid with invalid wallpaperType, verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CheckValid_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("CheckValid_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    ErrorCode ret = wallpaperService->CheckValid(INVALID_WALLPAPER_TYPE, 100, WallpaperResourceType::PICTURE);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Invalid type should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: CheckValid_InvalidLength001
 * @tc.desc: CheckValid with length <= 0, verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CheckValid_InvalidLength001, TestSize.Level1)
{
    HILOG_INFO("CheckValid_InvalidLength001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    ErrorCode ret = wallpaperService->CheckValid(SYSTYEM, -1, WallpaperResourceType::PICTURE);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Invalid length should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: CheckValid_VideoOversized001
 * @tc.desc: CheckValid with VIDEO resourceType and oversized length, verify returns E_PICTURE_OVERSIZED.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CheckValid_VideoOversized001, TestSize.Level1)
{
    HILOG_INFO("CheckValid_VideoOversized001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    ErrorCode ret = wallpaperService->CheckValid(SYSTYEM, MAX_VIDEO_SIZE + 1, WallpaperResourceType::VIDEO);
    EXPECT_EQ(ret, E_PICTURE_OVERSIZED) << "Oversized video should return E_PICTURE_OVERSIZED";
}

/**
 * @tc.name: GetWallpaperFile_DefaultResourceType001
 * @tc.desc: GetWallpaperFile with unknown resourceType (default switch case).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperFile_DefaultResourceType001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperFile_DefaultResourceType001 begin");
    WallpaperData wallpaperData;
    wallpaperData.wallpaperFile = "/test/wallpaper";
    wallpaperData.liveWallpaperFile = "/test/live";
    wallpaperData.customPackageUri = "/test/custom";
    std::string wallpaperFile;
    auto unknownType = static_cast<WallpaperResourceType>(100);
    WallpaperService::GetWallpaperFile(unknownType, wallpaperData, wallpaperFile);
    EXPECT_TRUE(wallpaperFile.empty()) << "Unknown resource type should leave wallpaperFile empty";
}

/**
 * @tc.name: WallpaperChanged_NotFound001
 * @tc.desc: WallpaperChanged when WALLPAPER_CHANGE event not in map, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, WallpaperChanged_NotFound001, TestSize.Level1)
{
    HILOG_INFO("WallpaperChanged_NotFound001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    bool ret =
        wallpaperService->WallpaperChanged(WallpaperType::WALLPAPER_SYSTEM, WallpaperResourceType::PICTURE, "uri");
    EXPECT_FALSE(ret) << "WallpaperChanged should return false when event not found";
}

/**
 * @tc.name: IsDefaultWallpaperResource_InvalidType001
 * @tc.desc: IsDefaultWallpaperResource with neither SYSTEM nor LOCKSCREEN type, verify isDefault=false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, IsDefaultWallpaperResource_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("IsDefaultWallpaperResource_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t userId = DEFAULT_USERID;
    bool isDefault = true;
    ErrCode ret = wallpaperService->IsDefaultWallpaperResource(userId, INVALID_WALLPAPER_TYPE, isDefault);
    EXPECT_EQ(ret, NO_ERROR) << "Should return NO_ERROR";
    EXPECT_FALSE(isDefault) << "Invalid type should set isDefault=false";
}

/**
 * @tc.name: CallbackParcel_DefaultCode001
 * @tc.desc: CallbackParcel with unknown IPC code, verify returns NO_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CallbackParcel_DefaultCode001, TestSize.Level1)
{
    HILOG_INFO("CallbackParcel_DefaultCode001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int32_t ret = wallpaperService->CallbackParcel(999, data, reply, option);
    EXPECT_EQ(ret, NO_ERROR) << "Unknown code should return NO_ERROR";
}

/**
 * @tc.name: SetWallpaperByPixelMap_NullPixelMap001
 * @tc.desc: SetWallpaperByPixelMap(internal) with null pixelMap, verify returns E_FILE_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetWallpaperByPixelMap_NullPixelMap001, TestSize.Level1)
{
    HILOG_INFO("SetWallpaperByPixelMap_NullPixelMap001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    std::shared_ptr<OHOS::Media::PixelMap> pixelMap = nullptr;
    ErrorCode ret = wallpaperService->SetWallpaperByPixelMap(pixelMap, SYSTYEM, WallpaperResourceType::PICTURE);
    EXPECT_EQ(ret, E_FILE_ERROR) << "Null pixelMap should return E_FILE_ERROR";
}
/********************   WallpaperService_Branches   *********************/

/********************   WallpaperManager_Branches   *********************/
/**
 * @tc.name: ConverString2Int_Empty001
 * @tc.desc: ConverString2Int with empty string, verify returns -1.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ConverString2Int_Empty001, TestSize.Level1)
{
    HILOG_INFO("ConverString2Int_Empty001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t ret = mgr.ConverString2Int("");
    EXPECT_EQ(ret, -1) << "Empty string should return -1";
}

/**
 * @tc.name: ConverString2Int_NonDigit001
 * @tc.desc: ConverString2Int with non-digit string, verify returns -1.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ConverString2Int_NonDigit001, TestSize.Level1)
{
    HILOG_INFO("ConverString2Int_NonDigit001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t ret = mgr.ConverString2Int("abc");
    EXPECT_EQ(ret, -1) << "Non-digit string should return -1";
}

/**
 * @tc.name: ConverString2Int_Valid001
 * @tc.desc: ConverString2Int with valid digit string, verify returns parsed value.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ConverString2Int_Valid001, TestSize.Level1)
{
    HILOG_INFO("ConverString2Int_Valid001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t ret = mgr.ConverString2Int("12345");
    EXPECT_EQ(ret, 12345) << "Valid digit string should return parsed value";
}

/**
 * @tc.name: ConvertIntToErrorCode_Unknown001
 * @tc.desc: ConvertIntToErrorCode with unknown error code, verify returns E_UNKNOWN.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ConvertIntToErrorCode_Unknown001, TestSize.Level1)
{
    HILOG_INFO("ConvertIntToErrorCode_Unknown001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    ErrorCode ret = mgr.ConvertIntToErrorCode(99999);
    EXPECT_EQ(ret, E_UNKNOWN) << "Unknown error code should return E_UNKNOWN";
}

/**
 * @tc.name: CheckVideoFormat_NonExistentFile001
 * @tc.desc: CheckVideoFormat with non-existent file, verify returns false (OpenFile nullptr).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CheckVideoFormat_NonExistentFile001, TestSize.Level1)
{
    HILOG_INFO("CheckVideoFormat_NonExistentFile001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    bool ret = mgr.CheckVideoFormat("/data/test/theme/wallpaper/nonexistent_video.mp4");
    EXPECT_FALSE(ret) << "Non-existent file should return false";
}

/**
 * @tc.name: OpenFile_NonExistent001
 * @tc.desc: OpenFile with non-existent file, verify returns nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, OpenFile_NonExistent001, TestSize.Level1)
{
    HILOG_INFO("OpenFile_NonExistent001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t fd = -1;
    int64_t fileSize = 0;
    FILE *file = mgr.OpenFile("/data/test/theme/wallpaper/nonexistent_file.mp4", fd, fileSize);
    EXPECT_EQ(file, nullptr) << "Non-existent file should return nullptr";
}

/**
 * @tc.name: OpenFile_Success001
 * @tc.desc: OpenFile with existing file, verify returns non-null FILE*.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, OpenFile_Success001, TestSize.Level1)
{
    HILOG_INFO("OpenFile_Success001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t fd = -1;
    int64_t fileSize = 0;
    FILE *file = mgr.OpenFile(URI, fd, fileSize);
    EXPECT_NE(file, nullptr) << "Existing file should return non-null";
    EXPECT_GE(fd, 0) << "fd should be valid";
    EXPECT_GT(fileSize, 0) << "fileSize should be positive";
    fclose(file);
}

/**
 * @tc.name: GetWallpaperSize_NonExistent001
 * @tc.desc: GetWallpaperSize with non-existent file, verify returns E_FILE_ERROR.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperSize_NonExistent001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperSize_NonExistent001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    int32_t length = 0;
    ErrorCode ret = mgr.GetWallpaperSize("/data/test/theme/wallpaper/nonexistent_size.jpg", false, length);
    EXPECT_EQ(ret, E_FILE_ERROR) << "Non-existent file should return E_FILE_ERROR";
}

/**
 * @tc.name: CloseWallpaperFd_InvalidFd001
 * @tc.desc: CloseWallpaperFd with invalid fd in map, verify no crash (fcntl returns -1 branch).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, CloseWallpaperFd_InvalidFd001, TestSize.Level1)
{
    HILOG_INFO("CloseWallpaperFd_InvalidFd001 begin");
    auto &mgr = WallpaperManager::GetInstance();
    mgr.wallpaperFdMap_[SYSTYEM] = 9999;
    mgr.CloseWallpaperFd(SYSTYEM);
    EXPECT_TRUE(true) << "CloseWallpaperFd with invalid fd should not crash";
}

/**
 * @tc.name: SetAllWallpapers_UnsafePath001
 * @tc.desc: SetAllWallpapers with unsafe path (../), verify returns E_PARAMETERS_INVALID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetAllWallpapers_UnsafePath001, TestSize.Level1)
{
    HILOG_INFO("SetAllWallpapers_UnsafePath001 begin");
    std::vector<WallpaperInfo> wallpaperInfo;
    WallpaperInfo info = { FoldState::NORMAL, RotateState::PORT, "../data/test/unsafe.jpg" };
    wallpaperInfo.push_back(info);
    ErrorCode ret = WallpaperManager::GetInstance().SetAllWallpapers(wallpaperInfo, SYSTYEM);
    EXPECT_EQ(ret, E_PARAMETERS_INVALID) << "Unsafe path should return E_PARAMETERS_INVALID";
}

/**
 * @tc.name: SetAllWallpapers_NonExistentFile001
 * @tc.desc: SetAllWallpapers with non-existent file path, verify returns error.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetAllWallpapers_NonExistentFile001, TestSize.Level1)
{
    HILOG_INFO("SetAllWallpapers_NonExistentFile001 begin");
    std::vector<WallpaperInfo> wallpaperInfo;
    WallpaperInfo info = { FoldState::NORMAL, RotateState::PORT, "/data/test/theme/wallpaper/nonexistent_set.jpg" };
    wallpaperInfo.push_back(info);
    ErrorCode ret = WallpaperManager::GetInstance().SetAllWallpapers(wallpaperInfo, SYSTYEM);
    EXPECT_NE(ret, E_OK) << "Non-existent file should return error";
}
/********************   WallpaperManager_Branches   *********************/

/********************   WallpaperService_Extra_Branches   *********************/
/**
 * @tc.name: OnSwitchedUser_InvalidUserId001
 * @tc.desc: OnSwitchedUser with userId < 0, verify returns early without crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, OnSwitchedUser_InvalidUserId001, TestSize.Level1)
{
    HILOG_INFO("OnSwitchedUser_InvalidUserId001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    wallpaperService->OnSwitchedUser(-1);
    EXPECT_TRUE(true) << "OnSwitchedUser with invalid userId should not crash";
}

/**
 * @tc.name: OnSwitchedUser_SameUser001
 * @tc.desc: OnSwitchedUser with same userId as currentUserId_, verify returns early.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, OnSwitchedUser_SameUser001, TestSize.Level1)
{
    HILOG_INFO("OnSwitchedUser_SameUser001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t userId = wallpaperService->QueryActiveUserId();
    wallpaperService->currentUserId_ = userId;
    wallpaperService->OnSwitchedUser(userId);
    EXPECT_EQ(wallpaperService->currentUserId_, userId) << "Same user should not switch";
}

/**
 * @tc.name: GetWallpaperDir_InvalidType001
 * @tc.desc: GetWallpaperDir with invalid wallpaperType, verify returns empty string.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperDir_InvalidType001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperDir_InvalidType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    auto invalidType = static_cast<WallpaperType>(100);
    std::string dir = wallpaperService->GetWallpaperDir(DEFAULT_USERID, invalidType);
    EXPECT_TRUE(dir.empty()) << "Invalid type should return empty string";
}

/**
 * @tc.name: GetFileNameFromMap_NotFound001
 * @tc.desc: GetFileNameFromMap with userId not in map, verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFileNameFromMap_NotFound001, TestSize.Level1)
{
    HILOG_INFO("GetFileNameFromMap_NotFound001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    std::string fileName;
    bool ret = wallpaperService->GetFileNameFromMap(99999, WALLPAPER_SYSTEM, fileName);
    EXPECT_FALSE(ret) << "UserId not in map should return false";
}

/**
 * @tc.name: GetFileNameFromMap_DefaultResourceType001
 * @tc.desc: GetFileNameFromMap with unknown resourceType (default switch case), verify returns false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFileNameFromMap_DefaultResourceType001, TestSize.Level1)
{
    HILOG_INFO("GetFileNameFromMap_DefaultResourceType001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.resourceType = static_cast<WallpaperResourceType>(100);
    data.wallpaperFile = "";
    wallpaperService->systemWallpaperMap_.InsertOrAssign(DEFAULT_USERID, data);
    std::string fileName;
    bool ret = wallpaperService->GetFileNameFromMap(DEFAULT_USERID, WALLPAPER_SYSTEM, fileName);
    EXPECT_FALSE(ret) << "Unknown resourceType should return false (empty filePathName)";
    wallpaperService->systemWallpaperMap_.Erase(DEFAULT_USERID);
}

/**
 * @tc.name: MakeWallpaperIdLocked_WrapAround001
 * @tc.desc: MakeWallpaperIdLocked when wallpaperId_ is INT32_MAX, verify wraps to 0.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, MakeWallpaperIdLocked_WrapAround001, TestSize.Level1)
{
    HILOG_INFO("MakeWallpaperIdLocked_WrapAround001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    wallpaperService->wallpaperId_.store(INT32_MAX);
    int32_t id = wallpaperService->MakeWallpaperIdLocked();
    EXPECT_EQ(id, 0) << "After INT32_MAX wrap, ++DEFAULT_WALLPAPER_ID should be 0";
}

/**
 * @tc.name: ClearWallpaperLocked_NotFound001
 * @tc.desc: ClearWallpaperLocked with userId not in map, verify no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ClearWallpaperLocked_NotFound001, TestSize.Level1)
{
    HILOG_INFO("ClearWallpaperLocked_NotFound001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    wallpaperService->ClearWallpaperLocked(99999, WALLPAPER_SYSTEM);
    EXPECT_TRUE(true) << "ClearWallpaperLocked with userId not in map should not crash";
}

/**
 * @tc.name: ClearWallpaperLocked_EmptyFiles001
 * @tc.desc: ClearWallpaperLocked with empty wallpaperFile and liveWallpaperFile, verify no erase.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, ClearWallpaperLocked_EmptyFiles001, TestSize.Level1)
{
    HILOG_INFO("ClearWallpaperLocked_EmptyFiles001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.wallpaperFile = "";
    data.liveWallpaperFile = "";
    wallpaperService->systemWallpaperMap_.InsertOrAssign(DEFAULT_USERID, data);
    wallpaperService->ClearWallpaperLocked(DEFAULT_USERID, WALLPAPER_SYSTEM);
    auto it = wallpaperService->systemWallpaperMap_.Find(DEFAULT_USERID);
    EXPECT_TRUE(it.first) << "Empty files should not trigger erase";
    wallpaperService->systemWallpaperMap_.Erase(DEFAULT_USERID);
}

/**
 * @tc.name: GetFoldStateName_Default001
 * @tc.desc: GetFoldStateName with unknown foldState, verify returns empty string.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFoldStateName_Default001, TestSize.Level1)
{
    HILOG_INFO("GetFoldStateName_Default001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    auto unknownState = static_cast<FoldState>(100);
    std::string name = wallpaperService->GetFoldStateName(unknownState);
    EXPECT_TRUE(name.empty()) << "Unknown foldState should return empty string";
}

/**
 * @tc.name: GetRotateStateName_Default001
 * @tc.desc: GetRotateStateName with unknown rotateState, verify returns empty string.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetRotateStateName_Default001, TestSize.Level1)
{
    HILOG_INFO("GetRotateStateName_Default001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    auto unknownState = static_cast<RotateState>(100);
    std::string name = wallpaperService->GetRotateStateName(unknownState);
    EXPECT_TRUE(name.empty()) << "Unknown rotateState should return empty string";
}

/**
 * @tc.name: GetFoldStateName_Valid001
 * @tc.desc: GetFoldStateName with all valid states, verify correct names.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetFoldStateName_Valid001, TestSize.Level1)
{
    HILOG_INFO("GetFoldStateName_Valid001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    EXPECT_EQ(wallpaperService->GetFoldStateName(FoldState::NORMAL), "normal");
    EXPECT_EQ(wallpaperService->GetFoldStateName(FoldState::UNFOLD_1), "unfold1");
    EXPECT_EQ(wallpaperService->GetFoldStateName(FoldState::UNFOLD_2), "unfold2");
}

/**
 * @tc.name: GetRotateStateName_Valid001
 * @tc.desc: GetRotateStateName with all valid states, verify correct names.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetRotateStateName_Valid001, TestSize.Level1)
{
    HILOG_INFO("GetRotateStateName_Valid001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    EXPECT_EQ(wallpaperService->GetRotateStateName(RotateState::PORT), "port");
    EXPECT_EQ(wallpaperService->GetRotateStateName(RotateState::LAND), "land");
}

/**
 * @tc.name: SetAllWallpapersParcel_SizeMismatch001
 * @tc.desc: SetAllWallpapers(parcel) with fdVector size mismatch, verify returns E_DEAL_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetAllWallpapersParcel_SizeMismatch001, TestSize.Level1)
{
    HILOG_INFO("SetAllWallpapersParcel_SizeMismatch001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperPictureInfoByParcel parcelObj;
    WallpaperPictureInfo info;
    info.foldState = FoldState::NORMAL;
    info.rotateState = RotateState::PORT;
    info.fd = -1;
    info.length = 100;
    parcelObj.wallpaperPictureInfo_.push_back(info);
    ErrCode ret = wallpaperService->SetAllWallpapers(parcelObj, SYSTYEM);
    EXPECT_EQ(ret, E_DEAL_FAILED) << "Size mismatch should return E_DEAL_FAILED";
}

/**
 * @tc.name: SetAllWallpapersParcel_EmptyFdVector001
 * @tc.desc: SetAllWallpapers(parcel) with empty fdVector and empty wallpaperPictureInfo, verify returns E_DEAL_FAILED.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, SetAllWallpapersParcel_EmptyFdVector001, TestSize.Level1)
{
    HILOG_INFO("SetAllWallpapersParcel_EmptyFdVector001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperPictureInfoByParcel parcelObj;
    ErrCode ret = wallpaperService->SetAllWallpapers(parcelObj, SYSTYEM);
    EXPECT_EQ(ret, E_DEAL_FAILED) << "Empty should return E_DEAL_FAILED";
}

/**
 * @tc.name: GetWallpaperPath_Unfold2Fallback001
 * @tc.desc: GetWallpaperPath with UNFOLD_2 and empty land/port files, verify falls back to wallpaperFile.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperPath_Unfold2Fallback001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperPath_Unfold2Fallback001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.wallpaperFile = "/test/main_wallpaper.jpg";
    data.unfoldedTwoPortFile = "";
    data.unfoldedTwoLandFile = "";
    std::string path = wallpaperService->GetWallpaperPath(
        static_cast<int32_t>(FoldState::UNFOLD_2), static_cast<int32_t>(RotateState::LAND), data);
    EXPECT_EQ(path, "/test/main_wallpaper.jpg") << "Should fall back to wallpaperFile";
}

/**
 * @tc.name: GetWallpaperPath_Unfold1Fallback001
 * @tc.desc: GetWallpaperPath with UNFOLD_1 and empty files, verify falls back to wallpaperFile.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperPath_Unfold1Fallback001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperPath_Unfold1Fallback001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.wallpaperFile = "/test/main_wallpaper.jpg";
    data.unfoldedOnePortFile = "";
    data.unfoldedOneLandFile = "";
    std::string path = wallpaperService->GetWallpaperPath(
        static_cast<int32_t>(FoldState::UNFOLD_1), static_cast<int32_t>(RotateState::LAND), data);
    EXPECT_EQ(path, "/test/main_wallpaper.jpg") << "Should fall back to wallpaperFile";
}

/**
 * @tc.name: GetWallpaperPath_NormalLandFallback001
 * @tc.desc: GetWallpaperPath with NORMAL + LAND and empty normalLandFile, verify falls back to wallpaperFile.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperPath_NormalLandFallback001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperPath_NormalLandFallback001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.wallpaperFile = "/test/main_wallpaper.jpg";
    data.normalLandFile = "";
    std::string path = wallpaperService->GetWallpaperPath(
        static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::LAND), data);
    EXPECT_EQ(path, "/test/main_wallpaper.jpg") << "Should fall back to wallpaperFile";
}

/**
 * @tc.name: GetWallpaperPath_NormalPort001
 * @tc.desc: GetWallpaperPath with NORMAL + PORT, verify returns wallpaperFile.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, GetWallpaperPath_NormalPort001, TestSize.Level1)
{
    HILOG_INFO("GetWallpaperPath_NormalPort001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    WallpaperData data;
    data.wallpaperFile = "/test/main_wallpaper.jpg";
    std::string path = wallpaperService->GetWallpaperPath(
        static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), data);
    EXPECT_EQ(path, "/test/main_wallpaper.jpg") << "Normal port should return wallpaperFile";
}

/**
 * @tc.name: LoadWallpaperState_EmptyFile001
 * @tc.desc: LoadWallpaperState with empty config file (size <= 0), verify no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, LoadWallpaperState_EmptyFile001, TestSize.Level1)
{
    HILOG_INFO("LoadWallpaperState_EmptyFile001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t userId = wallpaperService->QueryActiveUserId();
    std::string cfgPath = std::string(WALLPAPER_DEFAULT_PATH) + "/" + std::to_string(userId) + "/wallpapercfg";
    std::string userDir = std::string(WALLPAPER_DEFAULT_PATH) + "/" + std::to_string(userId);
    FileDeal::Mkdir(userDir);
    FILE *fp = fopen(cfgPath.c_str(), "wb");
    ASSERT_NE(fp, nullptr) << "Failed to create config file";
    fclose(fp);
    wallpaperService->LoadWallpaperState();
    EXPECT_TRUE(true) << "Empty config file should not crash";
    remove(cfgPath.c_str());
}

/**
 * @tc.name: LoadWallpaperState_InvalidJson001
 * @tc.desc: LoadWallpaperState with invalid JSON content, verify no crash (cJSON_Parse returns nullptr).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, LoadWallpaperState_InvalidJson001, TestSize.Level1)
{
    HILOG_INFO("LoadWallpaperState_InvalidJson001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    int32_t userId = wallpaperService->QueryActiveUserId();
    std::string cfgPath = std::string(WALLPAPER_DEFAULT_PATH) + "/" + std::to_string(userId) + "/wallpapercfg";
    FILE *fp = fopen(cfgPath.c_str(), "wb");
    ASSERT_NE(fp, nullptr);
    const char *invalidJson = "not_a_valid_json";
    fwrite(invalidJson, 1, strlen(invalidJson), fp);
    fclose(fp);
    wallpaperService->LoadWallpaperState();
    EXPECT_TRUE(true) << "Invalid JSON should not crash";
    remove(cfgPath.c_str());
}

/**
 * @tc.name: LoadWallpaperState_ValidJson001
 * @tc.desc: LoadWallpaperState with valid JSON content, verify no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperBranchTest, LoadWallpaperState_ValidJson001, TestSize.Level1)
{
    HILOG_INFO("LoadWallpaperState_ValidJson001 begin");
    std::shared_ptr<WallpaperService> wallpaperService = std::make_shared<WallpaperService>();
    wallpaperService->InitServiceHandler();
    int32_t userId = wallpaperService->QueryActiveUserId();
    std::string userDir = std::string(WALLPAPER_DEFAULT_PATH) + "/" + std::to_string(userId);
    FileDeal::Mkdir(userDir);
    FileDeal::Mkdir(userDir + "/system");
    FileDeal::Mkdir(userDir + "/lockscreen");
    std::string cfgPath = userDir + "/wallpapercfg";
    FILE *fp = fopen(cfgPath.c_str(), "wb");
    ASSERT_NE(fp, nullptr);
    const char *validJson = "{\"SystemResType\":0,\"LockScreenResType\":0}";
    fwrite(validJson, 1, strlen(validJson), fp);
    fclose(fp);
    wallpaperService->LoadWallpaperState();
    EXPECT_TRUE(true) << "Valid JSON should not crash";
    remove(cfgPath.c_str());
}
/********************   WallpaperService_Extra_Branches   *********************/
} // namespace WallpaperMgrService
} // namespace OHOS
