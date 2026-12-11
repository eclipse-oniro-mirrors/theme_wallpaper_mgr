/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include <fcntl.h>
#include <gtest/gtest.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <vector>

#include "hilog_wrapper.h"
#include "ipc_object_stub.h"
#include "iservice_registry.h"
#include "message_parcel.h"
#include "system_ability_definition.h"
#include "wallpaper_common.h"
#include "wallpaper_manager.h"
#include "wallpaper_manager_common_info.h"
#include "wallpaper_picture_info_by_parcel.h"
#include "wallpaper_service_load_callback.h"

using namespace testing::ext;
namespace OHOS {
namespace WallpaperMgrService {
namespace {
constexpr int32_t VECTOR_MAX_SIZE = 6;
constexpr int32_t INVALID_FOLD_STATE = 99;
constexpr int32_t INVALID_ROTATE_STATE = 99;
constexpr int32_t TEST_LENGTH = 128;
constexpr int32_t WRONG_SA_ID = 9999;
constexpr int32_t TEST_SA_ID = WALLPAPER_MANAGER_SERVICE_ID;
constexpr const char *TMP_FILE_PATH = "/data/local/tmp/wallpaper_pic_info_ut.tmp";

int32_t CreateValidFd()
{
    return open(TMP_FILE_PATH, O_CREAT | O_RDWR, S_IRUSR | S_IWUSR);
}

void WriteVectorSize(MessageParcel &parcel, int32_t vectorSize)
{
    parcel.WriteInt32(vectorSize);
}

void WriteItem(MessageParcel &parcel, int32_t foldState, int32_t rotateState, int32_t fd, int32_t length)
{
    parcel.WriteInt32(foldState);
    parcel.WriteInt32(rotateState);
    parcel.WriteFileDescriptor(fd);
    parcel.WriteInt32(length);
}

void WriteItemNoFd(MessageParcel &parcel, int32_t foldState, int32_t rotateState)
{
    parcel.WriteInt32(foldState);
    parcel.WriteInt32(rotateState);
}

WallpaperPictureInfo MakeItem(FoldState foldState, RotateState rotateState, int32_t fd, int32_t length)
{
    WallpaperPictureInfo item;
    item.foldState = foldState;
    item.rotateState = rotateState;
    item.fd = fd;
    item.length = length;
    return item;
}
} // namespace

class WallpaperPictureInfoByParcelTest : public testing::Test {
public:
    static void SetUpTestCase(void)
    {
    }
    static void TearDownTestCase(void)
    {
    }
    void SetUp()
    {
    }
    void TearDown()
    {
    }
};

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_EmptyVector_001
 * @tc.desc: Marshalling with empty vector, for-loop body not executed.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_EmptyVector_001, TestSize.Level1)
{
    WallpaperPictureInfoByParcel info;
    MessageParcel parcel;
    EXPECT_TRUE(info.Marshalling(parcel));
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_NonEmptyVector_001
 * @tc.desc: Marshalling with non-empty vector, for-loop body executed.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_NonEmptyVector_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    WallpaperPictureInfoByParcel info;
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, fd, TEST_LENGTH));
    MessageParcel parcel;
    EXPECT_TRUE(info.Marshalling(parcel));
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeTooLarge_001
 * @tc.desc: Unmarshalling with vectorSize > VECTOR_MAX_SIZE, return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeTooLarge_001,
    TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, VECTOR_MAX_SIZE + 1);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeNegative_001
 * @tc.desc: Unmarshalling with vectorSize < VECTOR_MIN_SIZE, return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeNegative_001,
    TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, -1);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeZero_001
 * @tc.desc: Unmarshalling with vectorSize == 0, for-loop not executed, return valid obj.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeZero_001,
    TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, 0);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    EXPECT_TRUE(obj->wallpaperPictureInfo_.empty());
    delete obj;
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_FoldNormalRotatePort_001
 * @tc.desc: Unmarshalling success path, foldState==NORMAL && rotateState==PORT && fd valid.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_FoldNormalRotatePort_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::NORMAL);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].rotateState, RotateState::PORT);
    EXPECT_GE(obj->wallpaperPictureInfo_[0].fd, 0);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].length, TEST_LENGTH);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold1_001
 * @tc.desc: Unmarshalling success path, foldState==UNFOLD_1 branch.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold1_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::UNFOLD_1), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::UNFOLD_1);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold2_001
 * @tc.desc: Unmarshalling success path, foldState==UNFOLD_2 branch.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold2_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::UNFOLD_2), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::UNFOLD_2);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_RotateLand_001
 * @tc.desc: Unmarshalling success path, rotateState==LAND branch.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_RotateLand_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::LAND), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].rotateState, RotateState::LAND);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidFoldState_001
 * @tc.desc: Unmarshalling with invalid foldState, return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidFoldState_001,
    TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItemNoFd(parcel, INVALID_FOLD_STATE, static_cast<int32_t>(RotateState::PORT));
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidRotateState_001
 * @tc.desc: Unmarshalling with invalid rotateState, return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidRotateState_001,
    TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItemNoFd(parcel, static_cast<int32_t>(FoldState::NORMAL), INVALID_ROTATE_STATE);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidFd_001
 * @tc.desc: Unmarshalling with ReadFileDescriptor fail (fd < 0), return nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_InvalidFd_001, TestSize.Level1)
{
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItemNoFd(parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT));
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_MultiItemsFdFail_001
 * @tc.desc: Unmarshalling with first item valid and second item fd invalid, CloseWallpaperInfoFd closes prior fd.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_MultiItemsFdFail_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 2);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    WriteItemNoFd(parcel, static_cast<int32_t>(FoldState::UNFOLD_1), static_cast<int32_t>(RotateState::LAND));
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_Empty_001
 * @tc.desc: CloseWallpaperInfoFd with empty vector, for-loop not executed.
 * @tc.type: FUNC
 */
HWTEST_F(
    WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_Empty_001, TestSize.Level1)
{
    std::vector<WallpaperPictureInfo> infos;
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    EXPECT_TRUE(infos.empty());
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_InvalidFd_001
 * @tc.desc: CloseWallpaperInfoFd with fd < 0, the close branch not taken.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_InvalidFd_001,
    TestSize.Level1)
{
    WallpaperPictureInfo item = MakeItem(FoldState::NORMAL, RotateState::PORT, -1, 0);
    std::vector<WallpaperPictureInfo> infos;
    infos.push_back(item);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    EXPECT_EQ(infos[0].fd, -1);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_ValidFd_001
 * @tc.desc: CloseWallpaperInfoFd with valid fd (fd >= 0), the close branch taken.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_ValidFd_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    WallpaperPictureInfo item = MakeItem(FoldState::NORMAL, RotateState::PORT, fd, TEST_LENGTH);
    std::vector<WallpaperPictureInfo> infos;
    infos.push_back(item);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_InvalidFd_001
 * @tc.desc: Marshalling with invalid fd (-1), WriteFileDescriptor fails, status=false, return false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_InvalidFd_001, TestSize.Level1)
{
    WallpaperPictureInfoByParcel info;
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, -1, TEST_LENGTH));
    MessageParcel parcel;
    EXPECT_FALSE(info.Marshalling(parcel));
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_MultiItems_001
 * @tc.desc: Marshalling with 2 valid items, for-loop iterates twice, return true.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_MultiItems_001, TestSize.Level1)
{
    int32_t fd1 = CreateValidFd();
    ASSERT_GE(fd1, 0);
    int32_t fd2 = CreateValidFd();
    ASSERT_GE(fd2, 0);
    WallpaperPictureInfoByParcel info;
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, fd1, TEST_LENGTH));
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::UNFOLD_1, RotateState::LAND, fd2, TEST_LENGTH));
    MessageParcel parcel;
    EXPECT_TRUE(info.Marshalling(parcel));
    close(fd1);
    close(fd2);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_MultiItemsOneInvalidFd_001
 * @tc.desc: Marshalling with 2 items, first invalid fd, status=false triggers break, second item not processed, return
 false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_MultiItemsOneInvalidFd_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    WallpaperPictureInfoByParcel info;
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, -1, TEST_LENGTH));
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::UNFOLD_1, RotateState::LAND, fd, TEST_LENGTH));
    MessageParcel parcel;
    EXPECT_FALSE(info.Marshalling(parcel));
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeMax_001
 * @tc.desc: Unmarshalling with vectorSize == VECTOR_MAX_SIZE (boundary), all items valid, return obj.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_VectorSizeMax_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, VECTOR_MAX_SIZE);
    for (int32_t i = 0; i < VECTOR_MAX_SIZE; i++) {
        WriteItem(
            parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    }
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), static_cast<size_t>(VECTOR_MAX_SIZE));
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_MultiItemsSuccess_001
 * @tc.desc: Unmarshalling with 2 valid items, both push_back succeed, return obj.release().
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Unmarshalling_MultiItemsSuccess_001,
    TestSize.Level1)
{
    int32_t fd1 = CreateValidFd();
    ASSERT_GE(fd1, 0);
    int32_t fd2 = CreateValidFd();
    ASSERT_GE(fd2, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 2);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd1, TEST_LENGTH);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::UNFOLD_1), static_cast<int32_t>(RotateState::LAND), fd2, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 2u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::NORMAL);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].rotateState, RotateState::PORT);
    EXPECT_EQ(obj->wallpaperPictureInfo_[1].foldState, FoldState::UNFOLD_1);
    EXPECT_EQ(obj->wallpaperPictureInfo_[1].rotateState, RotateState::LAND);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd1);
    close(fd2);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_SecondItemInvalidFoldState_001
 * @tc.desc: Unmarshalling, first item valid, second item invalid foldState, CloseWallpaperInfoFd on prior, return
 * nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_Unmarshalling_SecondItemInvalidFoldState_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 2);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    WriteItemNoFd(parcel, INVALID_FOLD_STATE, static_cast<int32_t>(RotateState::PORT));
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_SecondItemInvalidRotateState_001
 * @tc.desc: Unmarshalling, first item valid, second item invalid rotateState, CloseWallpaperInfoFd on prior, return
 * nullptr.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_Unmarshalling_SecondItemInvalidRotateState_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 2);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::NORMAL), static_cast<int32_t>(RotateState::PORT), fd, TEST_LENGTH);
    WriteItemNoFd(parcel, static_cast<int32_t>(FoldState::UNFOLD_1), INVALID_ROTATE_STATE);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    EXPECT_EQ(obj, nullptr);
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_MixedFds_001
 * @tc.desc: CloseWallpaperInfoFd with mixed valid and invalid fds in same vector, both branches taken.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_MixedFds_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    std::vector<WallpaperPictureInfo> infos;
    infos.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, fd, TEST_LENGTH));
    infos.push_back(MakeItem(FoldState::UNFOLD_1, RotateState::LAND, -1, 0));
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    EXPECT_EQ(infos[0].fd, -1);
    EXPECT_EQ(infos[1].fd, -1);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_Unmarshalling_RoundTrip_001
 * @tc.desc: Marshalling then Unmarshalling from same parcel, verify data integrity (UNFOLD_2 + LAND).
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest, WallpaperPictureInfoByParcelTest_Marshalling_Unmarshalling_RoundTrip_001,
    TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    WallpaperPictureInfoByParcel src;
    src.wallpaperPictureInfo_.push_back(MakeItem(FoldState::UNFOLD_2, RotateState::LAND, fd, TEST_LENGTH));
    MessageParcel parcel;
    ASSERT_TRUE(src.Marshalling(parcel));
    auto *dst = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(dst, nullptr);
    ASSERT_EQ(dst->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(dst->wallpaperPictureInfo_[0].foldState, FoldState::UNFOLD_2);
    EXPECT_EQ(dst->wallpaperPictureInfo_[0].rotateState, RotateState::LAND);
    EXPECT_EQ(dst->wallpaperPictureInfo_[0].length, TEST_LENGTH);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(dst->wallpaperPictureInfo_);
    delete dst;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Marshalling_SecondItemInvalidFd_001
 * @tc.desc: Marshalling with 2 items, first valid, second invalid fd, first iteration !status=false, second iteration
 * !status=true triggers break, return false.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_Marshalling_SecondItemInvalidFd_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    WallpaperPictureInfoByParcel info;
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, fd, TEST_LENGTH));
    info.wallpaperPictureInfo_.push_back(MakeItem(FoldState::UNFOLD_1, RotateState::LAND, -1, TEST_LENGTH));
    MessageParcel parcel;
    EXPECT_FALSE(info.Marshalling(parcel));
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold1RotateLand_001
 * @tc.desc: Unmarshalling success path, foldState==UNFOLD_1 && rotateState==LAND.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold1RotateLand_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::UNFOLD_1), static_cast<int32_t>(RotateState::LAND), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::UNFOLD_1);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].rotateState, RotateState::LAND);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold2RotateLand_001
 * @tc.desc: Unmarshalling success path, foldState==UNFOLD_2 && rotateState==LAND.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_Unmarshalling_FoldUnfold2RotateLand_001, TestSize.Level1)
{
    int32_t fd = CreateValidFd();
    ASSERT_GE(fd, 0);
    MessageParcel parcel;
    WriteVectorSize(parcel, 1);
    WriteItem(
        parcel, static_cast<int32_t>(FoldState::UNFOLD_2), static_cast<int32_t>(RotateState::LAND), fd, TEST_LENGTH);
    auto *obj = WallpaperPictureInfoByParcel::Unmarshalling(parcel);
    ASSERT_NE(obj, nullptr);
    ASSERT_EQ(obj->wallpaperPictureInfo_.size(), 1u);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].foldState, FoldState::UNFOLD_2);
    EXPECT_EQ(obj->wallpaperPictureInfo_[0].rotateState, RotateState::LAND);
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(obj->wallpaperPictureInfo_);
    delete obj;
    close(fd);
    unlink(TMP_FILE_PATH);
}

/**
 * @tc.name: WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_MultipleValidFds_001
 * @tc.desc: CloseWallpaperInfoFd with 2 valid fds, close branch (fd >= 0) taken multiple times in same loop.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperPictureInfoByParcelTest,
    WallpaperPictureInfoByParcelTest_CloseWallpaperInfoFd_MultipleValidFds_001, TestSize.Level1)
{
    int32_t fd1 = CreateValidFd();
    ASSERT_GE(fd1, 0);
    int32_t fd2 = CreateValidFd();
    ASSERT_GE(fd2, 0);
    std::vector<WallpaperPictureInfo> infos;
    infos.push_back(MakeItem(FoldState::NORMAL, RotateState::PORT, fd1, TEST_LENGTH));
    infos.push_back(MakeItem(FoldState::UNFOLD_1, RotateState::LAND, fd2, TEST_LENGTH));
    WallpaperPictureInfoByParcel::CloseWallpaperInfoFd(infos);
    EXPECT_EQ(infos[0].fd, -1);
    EXPECT_EQ(infos[1].fd, -1);
    unlink(TMP_FILE_PATH);
}

class WallpaperManagerTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp();
    void TearDown();
};

void WallpaperManagerTest::SetUpTestCase(void)
{
    HILOG_INFO("WallpaperManagerTest SetUpTestCase");
}

void WallpaperManagerTest::TearDownTestCase(void)
{
    HILOG_INFO("WallpaperManagerTest TearDownTestCase");
}

void WallpaperManagerTest::SetUp(void)
{
}

void WallpaperManagerTest::TearDown(void)
{
}

/**
 * @tc.name: OnLoadSystemAbilitySuccess_001
 * @tc.desc: OnLoadSystemAbilitySuccess with correct SA ID and valid remoteObject.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilitySuccess_001, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilitySuccess_001 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    sptr<IRemoteObject> remoteObject = new IPCObjectStub(u"test_load_callback");
    ASSERT_NE(remoteObject, nullptr);
    callback->OnLoadSystemAbilitySuccess(TEST_SA_ID, remoteObject);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilitySuccess_001 end");
}

/**
 * @tc.name: OnLoadSystemAbilitySuccess_002
 * @tc.desc: OnLoadSystemAbilitySuccess with wrong SA ID, should return early.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilitySuccess_002, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilitySuccess_002 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    sptr<IRemoteObject> remoteObject = new IPCObjectStub(u"test_load_callback");
    ASSERT_NE(remoteObject, nullptr);
    callback->OnLoadSystemAbilitySuccess(WRONG_SA_ID, remoteObject);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilitySuccess_002 end");
}

/**
 * @tc.name: OnLoadSystemAbilitySuccess_003
 * @tc.desc: OnLoadSystemAbilitySuccess with null remoteObject, should return early.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilitySuccess_003, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilitySuccess_003 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    callback->OnLoadSystemAbilitySuccess(TEST_SA_ID, nullptr);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilitySuccess_003 end");
}

/**
 * @tc.name: OnLoadSystemAbilitySuccess_004
 * @tc.desc: OnLoadSystemAbilitySuccess with wrong SA ID and null remoteObject,
 *           wrong SA ID check takes precedence.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilitySuccess_004, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilitySuccess_004 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    callback->OnLoadSystemAbilitySuccess(WRONG_SA_ID, nullptr);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilitySuccess_004 end");
}

/**
 * @tc.name: OnLoadSystemAbilityFail_001
 * @tc.desc: OnLoadSystemAbilityFail with wallpaper SA ID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilityFail_001, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilityFail_001 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    callback->OnLoadSystemAbilityFail(TEST_SA_ID);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilityFail_001 end");
}

/**
 * @tc.name: OnLoadSystemAbilityFail_002
 * @tc.desc: OnLoadSystemAbilityFail with wrong SA ID.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, OnLoadSystemAbilityFail_002, TestSize.Level1)
{
    HILOG_INFO("OnLoadSystemAbilityFail_002 begin");
    sptr<WallpaperServiceLoadCallback> callback = new WallpaperServiceLoadCallback();
    ASSERT_NE(callback, nullptr);
    callback->OnLoadSystemAbilityFail(WRONG_SA_ID);
    EXPECT_NE(callback, nullptr);
    HILOG_INFO("OnLoadSystemAbilityFail_002 end");
}

/**
 * @tc.name: GetService_001
 * @tc.desc: GetService returns cached proxy directly when wallpaperProxy_ is not null.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, GetService_001, TestSize.Level1)
{
    HILOG_INFO("GetService_001 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> firstCall = manager.GetService();
    if (firstCall == nullptr) {
        HILOG_INFO("GetService_001: service not available, skip cached proxy test");
        return;
    }
    sptr<IWallpaperService> secondCall = manager.GetService();
    EXPECT_EQ(secondCall, firstCall);
    HILOG_INFO("GetService_001 end");
}

/**
 * @tc.name: GetService_002
 * @tc.desc: GetService with null proxy triggers samgr lookup (CheckSystemAbility path).
 *           Verifies no crash and proxy is recovered when SA is registered.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, GetService_002, TestSize.Level1)
{
    HILOG_INFO("GetService_002 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> savedProxy = manager.wallpaperProxy_;
    manager.wallpaperProxy_ = nullptr;
    sptr<IWallpaperService> result = manager.GetService();
    if (result != nullptr) {
        EXPECT_EQ(manager.wallpaperProxy_, result);
    }
    HILOG_INFO("GetService_002 result proxy is %{public}s", result != nullptr ? "non-null" : "null");
    HILOG_INFO("GetService_002 end");
}

/**
 * @tc.name: GetService_003
 * @tc.desc: GetService after ResetService triggers full samgr lookup again,
 *           verifies deathRecipient_ re-creation branch.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, GetService_003, TestSize.Level1)
{
    HILOG_INFO("GetService_003 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> proxy = manager.GetService();
    if (proxy == nullptr) {
        HILOG_INFO("GetService_003: service not available, skip");
        return;
    }
    sptr<IRemoteObject> obj = proxy->AsObject();
    ASSERT_NE(obj, nullptr);
    wptr<IRemoteObject> weakObj = obj;
    manager.ResetService(weakObj);
    EXPECT_EQ(manager.wallpaperProxy_, nullptr);
    sptr<IWallpaperService> recovered = manager.GetService();
    EXPECT_NE(recovered, nullptr);
    HILOG_INFO("GetService_003 end");
}

/**
 * @tc.name: ResetService_001
 * @tc.desc: ResetService clears wallpaperProxy_ when remote matches.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, ResetService_001, TestSize.Level1)
{
    HILOG_INFO("ResetService_001 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> proxy = manager.GetService();
    if (proxy == nullptr) {
        HILOG_INFO("ResetService_001: service not available, skip");
        return;
    }
    sptr<IRemoteObject> obj = proxy->AsObject();
    ASSERT_NE(obj, nullptr);
    wptr<IRemoteObject> weakObj = obj;
    EXPECT_NE(manager.wallpaperProxy_, nullptr);
    manager.ResetService(weakObj);
    EXPECT_EQ(manager.wallpaperProxy_, nullptr);
    HILOG_INFO("ResetService_001 end");
}

/**
 * @tc.name: ResetService_002
 * @tc.desc: ResetService does not clear wallpaperProxy_ when remote does not match.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, ResetService_002, TestSize.Level1)
{
    HILOG_INFO("ResetService_002 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> proxy = manager.GetService();
    if (proxy == nullptr) {
        HILOG_INFO("ResetService_002: service not available, skip");
        return;
    }
    sptr<IRemoteObject> otherObj = new IPCObjectStub(u"different_remote");
    wptr<IRemoteObject> weakOther = otherObj;
    EXPECT_NE(manager.wallpaperProxy_, nullptr);
    manager.ResetService(weakOther);
    EXPECT_NE(manager.wallpaperProxy_, nullptr);
    HILOG_INFO("ResetService_002 end");
}

/**
 * @tc.name: ResetService_003
 * @tc.desc: ResetService with null wallpaperProxy_ does nothing, no crash.
 * @tc.type: FUNC
 */
HWTEST_F(WallpaperManagerTest, ResetService_003, TestSize.Level1)
{
    HILOG_INFO("ResetService_003 begin");
    auto &manager = WallpaperManager::GetInstance();
    sptr<IWallpaperService> savedProxy = manager.wallpaperProxy_;
    manager.wallpaperProxy_ = nullptr;
    sptr<IRemoteObject> dummyObj = new IPCObjectStub(u"dummy");
    wptr<IRemoteObject> weakDummy = dummyObj;
    manager.ResetService(weakDummy);
    EXPECT_EQ(manager.wallpaperProxy_, nullptr);
    manager.wallpaperProxy_ = savedProxy;
    HILOG_INFO("ResetService_003 end");
}

} // namespace WallpaperMgrService
} // namespace OHOS
