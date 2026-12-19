package com.luoye.dpt.config;

import com.luoye.dpt.util.FileUtils;
import com.luoye.dpt.util.StringUtils;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Properties;

/**
 * @author luoyesiqiu
 */
public class Const {

    private static final String BUILD_IDS_RESOURCE = "dpt-build-ids.properties";
    private static final String BUILD_IDS_FILE_NAME = "dpt-build-ids.properties";
    private static final String SHELL_FILES_DIR_NAME = "shell-files";

    // Declared before BUILD_IDS: loadBuildIds() sets it during static init.
    private static boolean buildIdsFromShellFiles = false;
    private static final Properties BUILD_IDS = loadBuildIds();

    /**
     * Prefer the ids file that ships next to the shell SO/dex. That file is written by the
     * shell build itself, so even an older dpt.jar uses exactly the names compiled into the
     * native library. The jar-embedded copy is only a fallback (e.g. unit tests).
     */
    private static Properties loadBuildIds() {
        Properties properties = new Properties();
        try {
            String executablePath = FileUtils.getExecutablePath();
            if (executablePath != null && !executablePath.isEmpty()) {
                File shellIdsFile = new File(executablePath,
                        SHELL_FILES_DIR_NAME + File.separator + BUILD_IDS_FILE_NAME);
                if (shellIdsFile.isFile()) {
                    try (InputStream inputStream = new FileInputStream(shellIdsFile)) {
                        properties.load(inputStream);
                    }
                    if (!isBlank(properties.getProperty("shellConfigAssetName"))
                            && !isBlank(properties.getProperty("dexesZipName"))
                            && !isBlank(properties.getProperty("codeItemAssetName"))
                            && !isBlank(properties.getProperty("libsDirName"))) {
                        buildIdsFromShellFiles = true;
                        return properties;
                    }
                    // Incomplete file: fall through to the jar copy.
                    properties.clear();
                }
            }
        } catch (Exception ignored) {
        }
        try (InputStream inputStream = Const.class.getClassLoader()
                .getResourceAsStream(BUILD_IDS_RESOURCE)) {
            if (inputStream != null) {
                properties.load(inputStream);
            }
        } catch (IOException ignored) {
        }
        return properties;
    }

    private static boolean isBlank(String value) {
        return value == null || value.trim().isEmpty();
    }

    public static boolean isBuildIdsFromShellFiles() {
        return buildIdsFromShellFiles;
    }

    private static String buildId(String key, String fallbackSuffix) {
        String value = BUILD_IDS.getProperty(key);
        if (value == null || value.trim().isEmpty()) {
            value = StringUtils.generateIdentifier(12) + (fallbackSuffix == null ? "" : fallbackSuffix);
        }
        return value.trim();
    }

    public static final String OPTION_OPEN_NOISY_LOG_LONG = "noisy-log";

    public static final String OPTION_NO_SIGN_PACKAGE_LONG = "no-sign";
    public static final String OPTION_NO_SIGN_PACKAGE = "x";

    public static final String OPTION_DUMP_CODE_LONG = "dump-code";

    public static final String OPTION_INPUT_FILE = "f";
    public static final String OPTION_INPUT_FILE_LONG = "package-file";

    public static final String OPTION_DEBUGGABLE_LONG = "debug";

    public static final String OPTION_DISABLE_APP_COMPONENT_FACTORY_LONG = "disable-acf";

    public static final String OPTION_OUTPUT_PATH = "o";
    public static final String OPTION_OUTPUT_PATH_LONG = "output";

    public static final String OPTION_EXCLUDE_ABI = "e";
    public static final String OPTION_EXCLUDE_ABI_LONG = "exclude-abi";

    public static final String OPTION_VERSION = "v";
    public static final String OPTION_VERSION_LONG = "version";

    public static final String OPTION_DO_NOT_PROTECT_CLASSES_RULES = "r";
    public static final String OPTION_DO_NOT_PROTECT_CLASSES_RULES_LONG = "rules-file";

    public static final String OPTION_KEEP_CLASSES = "K";
    public static final String OPTION_KEEP_CLASSES_LONG = "keep-classes";

    public static final String OPTION_SMALLER = "S";
    public static final String OPTION_SMALLER_LONG = "smaller";

    public static final String OPTION_PROTECT_CONFIG = "c";
    public static final String OPTION_PROTECT_CONFIG_LONG = "protect-config";

    public static final String OPTION_VERIFY_SIGN = "vs";
    public static final String OPTION_VERIFY_SIGN_LONG = "verify-sign";

    public static final String OPTION_DISABLE_FRIDA_DETECT_LONG = "disable-frida-detect";
    public static final String OPTION_DISABLE_CRC_DETECT_LONG = "disable-crc-detect";
    public static final String OPTION_DISABLE_ANTI_DEBUG_LONG = "disable-anti-debug";

    // Risk check flags: one int, each bit is a switch (1 = disable)
    public static final int FLAG_DISABLE_FRIDA_DETECT = 1;
    public static final int FLAG_DISABLE_CRC_DETECT = 1 << 1;
    public static final int FLAG_DISABLE_ANTI_DEBUG = 1 << 2;

    public static final String KEY_STORE_ASSET_NAME = "dpt.jks";
    public static final String KEY_STORE_ASSET_PATH = "assets/" + KEY_STORE_ASSET_NAME;
    public static final String STORE_PASSWORD = "android";
    public static final String KEY_PASSWORD = "android";
    public static final String KEY_ALIAS = "mt";
    public static final String DEFAULT_THREAD_NAME = "dpt";

    public static final String ROOT_OF_OUT_DIR = System.getProperty("java.io.tmpdir");

    public static final int MULTI_DEX_CODE_VERSION = 3;

    /** Dedicated section in the shell library that stores the per-build key. */
    public static final String KEY_DATA_SECTION_NAME = ".dpt.data";
    /** Initial content of the key section; replaced when the package is processed. */
    public static final String KEY_DATA_PLACEHOLDER = "1234567890abcdef";

    public static final String KEY_SHELL_CONFIG_STORE_NAME = buildId("shellConfigAssetName", "");
    public static final String KEY_BUILD_KEY_FILE_NAME = "build-key";
    public static final String KEY_DEXES_STORE_NAME = buildId("dexesZipName", ".zip");
    public static final String KEY_DEXES_STORE_UNALIGNED_NAME = KEY_DEXES_STORE_NAME + ".tmp";
    public static final String KEY_CODE_ITEM_STORE_NAME = buildId("codeItemAssetName", "");
    public static final String KEY_LIBS_DIR_NAME = buildId("libsDirName", "");
    /**
     * Class name used by the prebuilt shell dex. It is only a rewrite marker:
     * every protected package gets a fresh random JNI class name.
     */
    public static final String SHELL_JNI_TEMPLATE_CLASS_NAME = "JniBridge";
    /** Auto shell package placeholder; resolved to "{appPackage}.{random}" after package name is known. */
    public static final String SHELL_PACKAGE_NAME_AUTO = "<random>";
    public static final String RANDOM_DIR_NAME = StringUtils.generateIdentifier(16);

}