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

#ifndef WALLPAPER_SERVICE_LOAD_CALLBACK_H
#define WALLPAPER_SERVICE_LOAD_CALLBACK_H

#include "hilog_wrapper.h"
#include "system_ability_definition.h"
#include "system_ability_load_callback_stub.h"

namespace OHOS {
namespace WallpaperMgrService {
class WallpaperServiceLoadCallback : public SystemAbilityLoadCallbackStub {
public:
    WallpaperServiceLoadCallback() = default;
    virtual ~WallpaperServiceLoadCallback() = default;

    void OnLoadSystemAbilitySuccess(int32_t systemAbilityId, const sptr<IRemoteObject> &remoteObject) override
    {
        if (systemAbilityId != WALLPAPER_MANAGER_SERVICE_ID) {
            HILOG_ERROR("Incorrect SA Id: %{public}d", systemAbilityId);
            return;
        }
        if (remoteObject == nullptr) {
            HILOG_ERROR("remote object is nullptr");
            return;
        }
        HILOG_INFO("Load wallpaper system ability success, SA Id: %{public}d", systemAbilityId);
    }

    void OnLoadSystemAbilityFail(int32_t systemAbilityId) override
    {
        HILOG_ERROR("Load wallpaper SA: %{public}d failed", systemAbilityId);
    }
};
} // namespace WallpaperMgrService
} // namespace OHOS
#endif // WALLPAPER_SERVICE_LOAD_CALLBACK_H
