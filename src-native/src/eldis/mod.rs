//! The upstream adapter and example are unmodified Eldis 0.3.0 sources.
//! UI-0 pins that same revision in deps/eldis-system. See docs/native.md.
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
mod adapter;

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};
use wskit_contracts::{
    theme_config::{Material, SurfaceStyle},
    Density, ProfileId, ThemeSpec,
};
use wskit_design::{storage, Appearance, Environment};
use wskit_ui_win::{contrast_ratio, NativeTheme};

fn explain(error: std::io::Error) -> String {
    if error.kind() != ErrorKind::InvalidData {
        return error.to_string();
    }
    let message = error.to_string();
    if message.contains("8 KiB") {
        return "Файл темы больше 8 КиБ.".into();
    }
    if message.contains("unknown field") {
        return "В файле есть неизвестные параметры. Выберите тему Eldis версии 1.".into();
    }
    if message.contains("version, radius or blur") {
        return "Проверьте версию темы, радиус и размытие.".into();
    }
    "Проверьте формат JSON и значения полей темы Eldis версии 1.".into()
}

pub struct Themes {
    local: PathBuf,
    shared: PathBuf,
    pub current: Appearance,
    pub message: String,
}

impl Themes {
    pub fn load(root: &Path) -> Self {
        let local = root.join("TunnelGuard/native/appearance.json");
        let (current, message) = match storage::read(&local) {
            Ok(a) => (a, "Тема сохранена на этом устройстве.".into()),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                (Appearance::default(), "Штатная тема TunDeck.".into())
            }
            Err(e) => (
                Appearance::default(),
                format!("Не удалось прочитать тему. {}", explain(e)),
            ),
        };
        Self {
            local,
            shared: root.join("wskit/appearance.json"),
            current,
            message,
        }
    }

    pub fn apply(&mut self, source: Source<'_>) -> Result<NativeTheme, String> {
        let (next, message) = match source {
            Source::Shared => (
                storage::read(&self.shared)
                    .map_err(|e| format!("Общая тема недоступна. {}", explain(e)))?,
                "Загружена копия общей темы.",
            ),
            Source::File(path) => (storage::read(path).map_err(explain)?, "Тема импортирована."),
            Source::Reset => (Appearance::default(), "Восстановлена штатная тема."),
        };
        // Resolve before replacing either the last good local file or the visible theme.
        let native = resolve(next)?;
        if matches!(source, Source::Reset) {
            match fs::remove_file(&self.local) {
                Ok(()) => (),
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.to_string()),
            }
        } else {
            fs::create_dir_all(self.local.parent().unwrap()).map_err(|e| e.to_string())?;
            storage::write(&self.local, next).map_err(|e| e.to_string())?;
        }
        self.current = next;
        self.message = message.into();
        Ok(native)
    }
}

#[derive(Clone, Copy)]
pub enum Source<'a> {
    Shared,
    File(&'a Path),
    Reset,
}

pub fn resolve(a: Appearance) -> Result<NativeTheme, String> {
    let spec = ThemeSpec {
        density: match a.density {
            wskit_design::Density::Normal => Density::Normal,
            wskit_design::Density::Compact => Density::Compact,
        },
        material: Material::Solid,
        radius: a.radius,
        motion: a.motion,
        ..Default::default()
    };
    // This queries live Windows High Contrast, system colors and motion preferences.
    let native = NativeTheme::resolve(&spec, ProfileId::Work)?;
    project(a, native)
}

pub fn project(a: Appearance, mut native: NativeTheme) -> Result<NativeTheme, String> {
    let theme = a.resolve(Environment {
        reduce_motion: !native.motion,
        ..Default::default()
    })?;
    let mapped = adapter::map_with_density(theme, native.tokens, native.palette, native.density);
    if mapped.palette.is_high_contrast {
        native.motion = false;
        native.surface = SurfaceStyle::Outline;
        native.density.radius_dp = 0.;
        return Ok(native);
    }
    native.tokens = mapped.tokens;
    native.palette = mapped.palette;
    native.density = mapped.density;
    native.density.chip_height_dp = theme.metrics.control.into();
    native.motion = mapped.motion;
    native.surface = match mapped.surface_style {
        wskit_design::SurfaceStyle::Flat => SurfaceStyle::Flat,
        wskit_design::SurfaceStyle::Outline => SurfaceStyle::Outline,
        _ => SurfaceStyle::Solid,
    };
    let p = native.palette;
    if contrast_ratio(p.accent_text, p.accent) < 4.5
        || [
            p.bg,
            p.surface,
            p.surface_elevated,
            p.surface_hover,
            p.surface_active,
        ]
        .into_iter()
        .any(|bg| {
            contrast_ratio(p.text_primary, bg) < 4.5 || contrast_ratio(p.text_secondary, bg) < 4.5
        })
        || contrast_ratio(p.focus_ring, p.bg) < 3.0
    {
        native
            .warnings
            .push("Низкий контраст. Рекомендуется штатная тема.".into());
    }
    Ok(native)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_sample_and_role_mapping() {
        let a = Appearance::parse(include_str!("appearance.json")).unwrap();
        assert_eq!(a, Appearance::default());
        let custom = Appearance::parse(&include_str!("appearance.json").replace(
            "\"version\": 1", r##""version": 1, "paletteOverrides":{"accent":"#22DDCC","onAccent":"#101010","surfaceActive":"#112233","textDisabled":"#888888"}"##)).unwrap();
        let native = resolve(custom).unwrap();
        if !native.palette.is_high_contrast {
            assert_eq!(native.palette.accent, (34, 221, 204));
            assert_eq!(native.tokens.accent_text, (16, 16, 16));
            assert_eq!(native.palette.surface_active, (17, 34, 51));
            assert_eq!(native.palette.text_disabled, (136, 136, 136));
        }
    }

    #[test]
    fn invalid_import_preserves_last_good_file_and_reset_is_local() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("target");
        let root = tempfile::tempdir_in(dir).unwrap();
        let mut themes = Themes::load(root.path());
        fs::create_dir(root.path().join("wskit")).unwrap();
        let custom = Appearance {
            radius: 0,
            ..Default::default()
        };
        storage::write(&themes.shared, custom).unwrap();
        themes.apply(Source::Shared).unwrap();
        let bad = root.path().join("bad.json");
        for text in [
            include_str!("appearance.json").replace("\"version\": 1", "\"version\": 2"),
            include_str!("appearance.json")
                .replace("\"blur\": 28", r#""blur":28,"css":"url(remote)""#),
            " ".repeat(8193),
        ] {
            fs::write(&bad, text).unwrap();
            assert!(themes.apply(Source::File(&bad)).is_err());
            assert_eq!(themes.current, custom);
            assert_eq!(Themes::load(root.path()).current, custom);
        }
        themes.apply(Source::Reset).unwrap();
        assert_eq!(Themes::load(root.path()).current, Appearance::default());
        assert_eq!(storage::read(&themes.shared).unwrap(), custom);
    }
}
