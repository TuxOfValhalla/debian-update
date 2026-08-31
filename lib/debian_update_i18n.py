# --- [ debian_update_i18n: Localization Engine ] ---

import os
import json
import locale
import sys

LOCALES_DIR = "/usr/share/debian-update/locales"
if not os.path.exists(LOCALES_DIR):
    DEV_LOCALES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "locales")
    if os.path.exists(DEV_LOCALES):
        LOCALES_DIR = DEV_LOCALES

CONFIG_FILE = os.path.expanduser("~/.config/debian-update/config.json")

# --- [ I18nEngine Class ] ---
class I18nEngine:
    def __init__(self, override_lang=None):
        self.translations = {}
        self.fallback_translations = {}
        self.current_lang = "en"
        self.manual_override = None
        self.load_config()
        self.load_language(override_lang)

    def load_config(self):
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                    self.manual_override = cfg.get("language_override")
            except Exception:
                self.manual_override = None

    def save_language_override(self, lang_code):
        os.makedirs(os.path.dirname(CONFIG_FILE), exist_ok=True)
        cfg = {}
        if os.path.exists(CONFIG_FILE):
            try:
                with open(CONFIG_FILE, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
            except Exception:
                cfg = {}
        
        if lang_code is None or lang_code == "system":
            cfg.pop("language_override", None)
            self.manual_override = None
        else:
            cfg["language_override"] = lang_code
            self.manual_override = lang_code

        try:
            with open(CONFIG_FILE, 'w', encoding='utf-8') as f:
                json.dump(cfg, f, indent=2)
        except Exception:
            pass

        self.load_language()

    def _detect_language(self):
        if self.manual_override and self.manual_override != "system":
            return self.manual_override

        alias_map = {
            "no": "nb",
            "sme": "se",
            "zh_cn": "zh",
            "zh_tw": "zh",
            "pt_br": "pt"
        }

        for env_var in ('LC_ALL', 'LC_MESSAGES', 'LANG', 'LANGUAGE'):
            val = os.environ.get(env_var)
            if val:
                primary = val.split(':')[0]
                full_code = primary.split('.')[0].lower()
                short_code = full_code.split('_')[0]

                if full_code in alias_map:
                    return alias_map[full_code]
                if short_code in alias_map:
                    return alias_map[short_code]
                if short_code and short_code not in ('c', 'posix'):
                    return short_code

        try:
            sys_lang = locale.getdefaultlocale()[0]
            if sys_lang:
                full_code = sys_lang.split('.')[0].lower()
                short_code = full_code.split('_')[0]
                if full_code in alias_map:
                    return alias_map[full_code]
                if short_code in alias_map:
                    return alias_map[short_code]
                if short_code and short_code not in ('c', 'posix'):
                    return short_code
        except Exception:
            pass

        return "en"

    def load_language(self, lang_code=None):
        if not lang_code:
            lang_code = self._detect_language()

        self.current_lang = lang_code

        en_path = os.path.join(LOCALES_DIR, "en.json")
        if os.path.exists(en_path):
            try:
                with open(en_path, 'r', encoding='utf-8') as f:
                    self.fallback_translations = json.load(f)
            except Exception:
                self.fallback_translations = {}

        target_path = os.path.join(LOCALES_DIR, f"{lang_code}.json")
        if os.path.exists(target_path):
            try:
                with open(target_path, 'r', encoding='utf-8') as f:
                    self.translations = json.load(f)
            except Exception:
                self.translations = self.fallback_translations
        else:
            self.translations = self.fallback_translations

    def get_available_languages(self):
        langs = {}
        if os.path.exists(LOCALES_DIR):
            for f in sorted(os.listdir(LOCALES_DIR)):
                if f.endswith(".json"):
                    code = f[:-5]
                    try:
                        with open(os.path.join(LOCALES_DIR, f), 'r', encoding='utf-8') as jf:
                            d = json.load(jf)
                            langs[code] = d.get("LANG_NAME", code)
                    except Exception:
                        langs[code] = code
        return langs

    def get(self, key, **kwargs):
        text = self.translations.get(key) or self.fallback_translations.get(key) or key
        if kwargs:
            try:
                return text.format(**kwargs)
            except Exception:
                return text
        return text

i18n = I18nEngine()
_ = i18n.get

if __name__ == "__main__":
    if len(sys.argv) > 1:
        key = sys.argv[1]
        kwargs = {}
        for arg in sys.argv[2:]:
            if '=' in arg:
                k, v = arg.split('=', 1)
                kwargs[k] = v
        print(_(key, **kwargs))
