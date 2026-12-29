package com.accessibilitymanager.probe;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.content.ComponentName;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface;

/**
 * 目标应用进程内的防无障碍检测 Hook。
 *
 * <p>1. 解决的真实场景与 OEM 行为：Android 17 的 AccessibilityManager.isEnabled() 直接读取
 *    客户端 mIsEnabled，Settings.Secure 也可能命中 NameValueCache.mValues；二者均不经过
 *    system_server 的 AMS.addClient 或 ContentProvider.Transport.call，只 Hook 系统层会漏检。
 * <p>2. 前置假设与判断边界：模块必须勾选目标应用作用域，且本类只在目标应用常规进程运行；
 *    管理器自身、系统进程与两个自检子进程全部跳过。Hook 内只读不可变纯内存快照，绝不读 Settings。
 * <p>3. 兜底补偿策略：配置读取失败保留上次已知良好策略；可见服务构造失败时降级隐藏全部服务，
 *    绝不回退真实列表；每个 Hook 独立 PROTECTIVE，不影响目标应用其他逻辑与保活主链路。
 */
final class ClientHideHook {

    static final String PREFS_NAME = "a11y_hide_client_config";
    static final String KEY_ENABLED = "enabled";
    static final String KEY_TARGET = "target";
    static final String KEY_MODE = "mode";
    static final String KEY_SERVICES = "services";
    static final String KEY_FEEDBACK = "feedback";
    static final String KEY_UPDATED_AT = "updated_at";

    private static final long CONFIG_TTL_MS = 3_000L;
    private static final String CLASS_ACCESSIBILITY_MANAGER =
            "android.view.accessibility.AccessibilityManager";
    private static final String CLASS_NAME_VALUE_CACHE = "android.provider.Settings$NameValueCache";

    private static volatile SharedPreferences sRemotePrefs;
    private static volatile ClientHidePolicy sPolicy = ClientHidePolicy.INACTIVE;
    private static volatile long sLastLoadAttemptAt;
    private static volatile boolean sInstalled;
    private static volatile String sOwnPackage = "";

    private static final AtomicLong sIsEnabledEntries = new AtomicLong();
    private static final AtomicLong sTouchEntries = new AtomicLong();
    private static final AtomicLong sListEntries = new AtomicLong();
    private static final AtomicLong sSettingsEntries = new AtomicLong();
    private static final AtomicLong sHits = new AtomicLong();

    private ClientHideHook() {
    }

    /** 不可变策略快照，热路径只读 volatile 引用，不解析字符串、不读文件、不做 IPC。 */
    static final class ClientHidePolicy {
        static final ClientHidePolicy INACTIVE = new ClientHidePolicy(
                false, AccessibilityHideGuard.MODE_HIDE, "", Collections.<String>emptySet());

        final boolean active;
        final int mode;
        final String secureServicesValue;
        final Set<String> visibleServices;

        ClientHidePolicy(boolean active, int mode,
                String secureServicesValue, Set<String> visibleServices) {
            this.active = active;
            this.mode = mode;
            this.secureServicesValue = secureServicesValue == null ? "" : secureServicesValue;
            this.visibleServices = visibleServices == null
                    ? Collections.<String>emptySet()
                    : Collections.unmodifiableSet(new LinkedHashSet<>(visibleServices));
        }

        boolean hideAll() {
            return mode == AccessibilityHideGuard.MODE_HIDE;
        }
    }

    /**
     * 安装目标应用进程 Hook。
     *
     * <p>1. 解决的真实场景：仅勾选「系统框架」时模块代码不会进入第三方应用进程，
     *    因而无法覆盖客户端缓存读取；本方法在 onPackageReady 阶段安装公开框架方法。
     * <p>2. 前置假设与判断边界：isFirstPackage 且非管理器/系统进程才安装；重复回调直接复用。
     * <p>3. 兜底补偿策略：单个方法不存在或挂载失败只记日志，其他入口继续尝试。
     */
    static void install(XposedModule module, XposedModuleInterface.PackageReadyParam param) {
        if (module == null || param == null || !param.isFirstPackage() || sInstalled) {
            return;
        }
        String packageName = param.getPackageName();
        String processName = param.getApplicationInfo() != null
                ? param.getApplicationInfo().processName : packageName;
        if (shouldSkipProcess(packageName, processName)) {
            return;
        }
        sOwnPackage = packageName;
        try {
            sRemotePrefs = module.getRemotePreferences(PREFS_NAME);
        } catch (Throwable t) {
            android.util.Log.w("A11yClientHide", "read remote preferences failed", t);
        }
        ClassLoader loader = param.getClassLoader();
        List<String> failures = new ArrayList<>();
        installAccessibilityHooks(module, loader, failures);
        installSettingsCacheHook(module, loader, failures);
        sInstalled = true;
        android.util.Log.i("A11yClientHide", "installed for " + packageName
                + " failures=" + failures);
    }

    static boolean shouldSkipProcess(String packageName, String processName) {
        if (packageName == null) {
            return true;
        }
        if ("android".equals(packageName) || "system".equals(packageName)) {
            return true;
        }
        if (packageName.equals(AutoRepairEntry.MANAGER_PACKAGE)) {
            // 包括 :hide_probe / :hide_probe_visible：自检必须只经过 system_server 入口，
            // 避免应用层 Hook 提前返回伪装值，污染冷进程原始观测。
            return true;
        }
        return processName != null && "system_server".equals(processName);
    }

    private static void installAccessibilityHooks(XposedModule module, ClassLoader loader,
            List<String> failures) {
        try {
            Class<?> managerClass = loader.loadClass(CLASS_ACCESSIBILITY_MANAGER);
            hook(module, managerClass, "isEnabled", new Class<?>[0], "a11y_client_is_enabled",
                    chain -> {
                        sIsEnabledEntries.incrementAndGet();
                        ClientHidePolicy policy = policyForCurrentProcess();
                        if (policy.active) {
                            sHits.incrementAndGet();
                            return !policy.hideAll();
                        }
                        return chain.proceed();
                    }, failures);
            hook(module, managerClass, "isTouchExplorationEnabled", new Class<?>[0],
                    "a11y_client_touch_exploration", chain -> {
                        sTouchEntries.incrementAndGet();
                        // 与 AMS.addClient 保持一致：严禁仅因伪装读屏服务就凭空开启触摸探索。
                        return policyForCurrentProcess().active ? Boolean.FALSE : chain.proceed();
                    }, failures);
            for (Method method : managerClass.getDeclaredMethods()) {
                if (!"getEnabledAccessibilityServiceList".equals(method.getName())) {
                    continue;
                }
                Class<?>[] params = method.getParameterTypes();
                if (params.length == 1 && isIntType(params[0])) {
                    final String hookId = "a11y_client_enabled_list_1";
                    module.hook(method).setId(hookId)
                            .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                            .intercept(chain -> {
                                sListEntries.incrementAndGet();
                                ClientHidePolicy policy = policyForCurrentProcess();
                                if (!policy.active) {
                                    return chain.proceed();
                                }
                                int feedbackType = extractIntArg(chain.getArgs(), 0, -1);
                                return buildVisibleServiceList(policy, feedbackType);
                            });
                } else if (params.length == 2 && isIntType(params[0]) && isIntType(params[1])) {
                    final String hookId = "a11y_client_enabled_list_2";
                    module.hook(method).setId(hookId)
                            .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                            .intercept(chain -> {
                                sListEntries.incrementAndGet();
                                ClientHidePolicy policy = policyForCurrentProcess();
                                if (!policy.active) {
                                    return chain.proceed();
                                }
                                int feedbackType = extractIntArg(chain.getArgs(), 0, -1);
                                return buildVisibleServiceList(policy, feedbackType);
                            });
                }
            }
        } catch (Throwable t) {
            failures.add("accessibility:" + t);
            android.util.Log.w("A11yClientHide", "install accessibility hooks failed", t);
        }
    }

    private static void installSettingsCacheHook(XposedModule module, ClassLoader loader,
            List<String> failures) {
        try {
            Class<?> cacheClass = loader.loadClass(CLASS_NAME_VALUE_CACHE);
            Method method = AccessibilityHideGuard.findSettingsNameValueCacheMethod(cacheClass);
            if (method == null) {
                failures.add("settingsMethodNotFound");
                return;
            }
            module.hook(method).setId("a11y_client_settings_cache")
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept(chain -> {
                        sSettingsEntries.incrementAndGet();
                        // 先执行一次原方法，异常原样透传；绝不在 Hook 内读 Settings 或二次 proceed。
                        Object result = chain.proceed();
                        ClientHidePolicy policy = policyForCurrentProcess();
                        if (!policy.active) {
                            return result;
                        }
                        String key = extractStringArg(chain.getArgs(), 1, null);
                        String replacement = AccessibilityHideGuard.replacementValueForSecureKey(
                                key, policy.mode, policy.secureServicesValue);
                        if (replacement != null) {
                            sHits.incrementAndGet();
                            return replacement;
                        }
                        return result;
                    });
        } catch (Throwable t) {
            failures.add("settings:" + t);
            android.util.Log.w("A11yClientHide", "install settings cache hook failed", t);
        }
    }

    private static void hook(XposedModule module, Class<?> target, String name, Class<?>[] params,
            String id, XposedInterface.Hooker hooker, List<String> failures) {
        try {
            Method method = target.getDeclaredMethod(name, params);
            module.hook(method).setId(id)
                    .setExceptionMode(XposedInterface.ExceptionMode.PROTECTIVE)
                    .intercept(hooker);
        } catch (Throwable t) {
            failures.add(name + ":" + t);
            android.util.Log.w("A11yClientHide", "hook " + name + " failed", t);
        }
    }

    /**
     * 读取当前进程策略，3 秒 TTL 懒刷新。
     *
     * <p>1. 解决的真实场景：每调用一次 Settings API 都读远程偏好会造成明显开销与重入风险。
     * <p>2. 前置假设与判断边界：只在命中已安装 Hook 时检查时间；失败不发布空策略，保留旧快照。
     * <p>3. 兜底补偿策略：无远程偏好或读取异常时返回 INACTIVE，避免错误隐藏其他应用。
     */
    private static ClientHidePolicy policyForCurrentProcess() {
        ClientHidePolicy current = sPolicy;
        long now = SystemClock.elapsedRealtime();
        if (now - sLastLoadAttemptAt < CONFIG_TTL_MS) {
            return current;
        }
        sLastLoadAttemptAt = now;
        SharedPreferences prefs = sRemotePrefs;
        if (prefs == null) {
            return current;
        }
        try {
            if (!prefs.getBoolean(KEY_ENABLED, false)) {
                sPolicy = ClientHidePolicy.INACTIVE;
                return sPolicy;
            }
        String target = prefs.getString(KEY_TARGET, "");
        if (target == null || !target.equals(sOwnPackage)) {
            sPolicy = ClientHidePolicy.INACTIVE;
            return sPolicy;
        }
        String modeValue = prefs.getString(KEY_MODE, "hide");
        int mode = "spoof".equals(modeValue)
                ? AccessibilityHideGuard.MODE_SPOOF_READER
                : AccessibilityHideGuard.MODE_HIDE;
        Set<String> components = AccessibilityHideGuard.parseServiceComponentSet(
                    prefs.getString(KEY_SERVICES, ""));
        String secureServices = AccessibilityHideGuard.normalizeServiceComponentList(components);
        if (mode == AccessibilityHideGuard.MODE_SPOOF_READER && secureServices.isEmpty()) {
            // P0 防泄露：仅显示模式无有效服务时降级为隐藏全部服务。
            mode = AccessibilityHideGuard.MODE_HIDE;
            secureServices = "";
        }
            sPolicy = new ClientHidePolicy(true, mode, secureServices, components);
            return sPolicy;
        } catch (Throwable t) {
            android.util.Log.w("A11yClientHide", "load policy failed; keep last good policy", t);
            return current;
        }
    }

    private static List<AccessibilityServiceInfo> buildVisibleServiceList(
            ClientHidePolicy policy, int requestedFeedbackType) {
        if (!policy.active || policy.hideAll() || requestedFeedbackType == 0) {
            return Collections.emptyList();
        }
        List<AccessibilityServiceInfo> result = new ArrayList<>();
        for (String component : policy.visibleServices) {
            ComponentName cn = ComponentName.unflattenFromString(component);
            if (cn == null) {
                continue;
            }
            // 客户端无 AMS/PM，无法还原每个真实服务的 feedbackType；按公开 FEEDBACK_SPOKEN 掩码兼容
            // FEEDBACK_ALL_MASK(-1) 与 FEEDBACK_SPOKEN(1)，避免返回空列表导致可见模式失真。
            if (!AccessibilityHideGuard.matchesFeedbackType(
                    AccessibilityServiceInfo.FEEDBACK_SPOKEN, requestedFeedbackType)) {
                continue;
            }
            AccessibilityServiceInfo info = new AccessibilityServiceInfo();
            info.feedbackType = AccessibilityServiceInfo.FEEDBACK_SPOKEN;
            info.packageNames = new String[] { cn.getPackageName() };
            setPrivateField(info, "mComponentName", cn);
            setPrivateField(info, "mIsAccessibilityTool", Boolean.TRUE);
            result.add(info);
        }
        if (result.isEmpty()) {
            return Collections.emptyList();
        }
        return result;
    }

    private static void setPrivateField(Object target, String name, Object value) {
        try {
            java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
            field.setAccessible(true);
            field.set(target, value);
        } catch (Throwable ignored) {
            // 字段在部分 OEM 版本不存在时保留公开字段，不抛出异常影响目标应用。
        }
    }

    private static boolean isIntType(Class<?> type) {
        return type == int.class || type == Integer.class;
    }

    private static int extractIntArg(List<?> args, int index, int fallback) {
        if (args == null || index < 0 || index >= args.size()) {
            return fallback;
        }
        Object value = args.get(index);
        return value instanceof Integer ? (Integer) value : fallback;
    }

    private static String extractStringArg(List<?> args, int index, String fallback) {
        if (args == null || index < 0 || index >= args.size()) {
            return fallback;
        }
        Object value = args.get(index);
        return value instanceof String ? (String) value : fallback;
    }

    static Map<String, Long> diagnosticCounters() {
        Map<String, Long> out = new java.util.LinkedHashMap<>();
        out.put("isEnabled", sIsEnabledEntries.get());
        out.put("touchExploration", sTouchEntries.get());
        out.put("enabledList", sListEntries.get());
        out.put("settingsCache", sSettingsEntries.get());
        out.put("hits", sHits.get());
        return out;
    }

    static void resetForTesting() {
        sPolicy = ClientHidePolicy.INACTIVE;
        sRemotePrefs = null;
        sLastLoadAttemptAt = 0L;
        sInstalled = false;
        sOwnPackage = "";
        sIsEnabledEntries.set(0L);
        sTouchEntries.set(0L);
        sListEntries.set(0L);
        sSettingsEntries.set(0L);
        sHits.set(0L);
    }
}
