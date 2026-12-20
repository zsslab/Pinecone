//! Parser for `MicrosoftGame.config` — the GDK title manifest.
//!
//! Schema source: Microsoft's official `GameConfigSchema.xsd` (published in the GDK
//! docs, "MicrosoftGame.config additional reference"). Root element is `<Game>` with
//! a required `configVersion` attribute (0 or 1; GDK >= Oct 2023 requires 1).
//!
//! Key identity fields this module extracts and derives:
//!
//! - `<Identity Name Publisher Version ResourceId?>` — package identity.
//!   `Name` is the package name (3..=50, dotted ASCII identifiers), `Publisher` is an
//!   X.509-style distinguished name (`CN=...`), `Version` is a 4-part quad that
//!   defaults to `1.0.0.0` and must not be `0.0.0.0`.
//! - `<TitleId>` — 8 hex chars, the Xbox Live title identity from Partner Center.
//!   The VS template default is `FFFFFFFF` (placeholder).
//! - `<MSAAppId>` — 16 hex chars or a GUID.
//! - `<StoreId>` — 12 chars from `[0-9bcdnprstvwxyz]`-ish set (no a/e/g/h/i/j/go/qu/u).
//!
//! Note: the MSIX package family / full name cannot be derived from this file — the
//! `_<publisher-id>` suffix (e.g. `8wekyb3d8bbwe`) is a store-assigned PublisherId
//! that only appears in the package manifest or store databases (e.g. a TitleId
//! lookup at https://dbox.tools/titles/xboxseriesxs/<TitleId>).
//!
//! Architecture: GDK console titles are always x64 (`Gaming.Xbox.Scarlett.x64` /
//! `Gaming.Xbox.XboxOne.x64`); PC titles may declare `x86` via
//! `<DesktopRegistration><ProcessorArchitecture>`.
//!
//! Note: the XVD *content ID* (VDUID) is NOT derivable from this file — it comes from
//! the package. `<DevelopmentOnly><ContentIdOverride>` only exists on dev kits.

use roxmltree::{Document, Node};

/// A 4-part version (e.g. `1.18.3064.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct VersionQuad(pub u16, pub u16, pub u16, pub u16);

impl VersionQuad {
    pub const DEFAULT: VersionQuad = VersionQuad(1, 0, 0, 0);

    pub fn parse(s: &str) -> Option<VersionQuad> {
        let mut parts = s.trim().split('.');
        let mut v = [0u16; 4];
        for slot in v.iter_mut() {
            let p = parts.next()?;
            if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *slot = p.parse().ok()?;
        }
        parts.next().is_none().then_some(VersionQuad(v[0], v[1], v[2], v[3]))
    }
}

impl std::fmt::Display for VersionQuad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}.{}", self.0, self.1, self.2, self.3)
    }
}

#[derive(Debug, Clone)]
pub struct Executable {
    pub name: String,
    /// `TargetDeviceFamily` attribute: `XboxOne`, `Scarlett`, or `PC` (may be absent).
    pub target_device_family: Option<String>,
    /// Application id, e.g. `Game`.
    pub id: Option<String>,
    pub is_dev_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VirtualMachine {
    /// `<XboxAnacondaTitleMemory>` — Series X title memory (`Standard`/`Advanced`).
    pub series_x: Option<String>,
    /// `<XboxLockhartTitleMemory>` — Series S title memory.
    pub series_s: Option<String>,
    /// `<XboxOneXTitleMemory>` — Xbox One X title memory.
    pub xbox_one_x: Option<String>,
    pub smt_enabled: Option<bool>,
    pub requires_era_shim: Option<bool>,
    /// Back-compat generation ceiling for Xbox One titles on Series (`XboxOne`/`Scarlett`).
    pub xbox_compatibility: Option<String>,
}

#[derive(Debug, Clone)]
pub struct GameConfig {
    // Root
    /// `configVersion` attribute of `<Game>` (0 or 1 per schema).
    pub config_version: Option<u32>,
    /// Root element name actually found (schema expects `Game`; kept for diagnosis).
    pub root_element: String,

    // <Identity>
    /// Package name, e.g. `Microsoft.MinecraftBeta`.
    pub name: String,
    /// Raw `Publisher` attribute, e.g. `CN=Microsoft Corporation`.
    pub publisher: String,
    /// Package version; defaults to `1.0.0.0` when the attribute is absent.
    pub version: VersionQuad,
    /// Whether `Version` was explicitly present in the file.
    pub version_explicit: bool,
    pub resource_id: Option<String>,
    /// Processor architecture: `x64` for console titles; PC titles may declare `x86`.
    pub architecture: String,

    // Xbox Live / store identity
    /// 8 hex chars, from Partner Center. `None` if absent.
    pub title_id: Option<String>,
    pub msa_app_id: Option<String>,
    pub store_id: Option<String>,

    // Console specifics
    /// Required Game OS version (`<GameOsVersion>`), if declared.
    pub game_os_version: Option<VersionQuad>,
    pub executables: Vec<Executable>,
    pub display_name: Option<String>,
    pub publisher_display_name: Option<String>,
    pub virtual_machine: VirtualMachine,
    pub requires_xbox_live: Option<bool>,
    pub advanced_user_model: Option<bool>,
    pub persistent_local_storage_mb: Option<u32>,
    /// Dev-kit-only overrides (meaningless on retail packages).
    pub content_id_override: Option<String>,
    pub ekbid_override: Option<String>,

    /// Non-fatal problems noticed while parsing (placeholders, oddities, schema drift).
    pub warnings: Vec<String>,
}

#[derive(Debug)]
pub enum ConfigError {
    /// File is not well-formed XML.
    Xml(String),
    /// Missing required structure (no `<Identity>` etc.).
    Malformed(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Xml(e) => write!(f, "XML parse error: {e}"),
            ConfigError::Malformed(e) => write!(f, "malformed MicrosoftGame.config: {e}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl GameConfig {
    /// Parse a `MicrosoftGame.config` from XML text. Tolerant: unknown elements are
    /// ignored, missing optional elements become `None`, and schema oddities are
    /// reported through `warnings` rather than hard errors.
    pub fn parse(xml: &str) -> Result<GameConfig, ConfigError> {
        let doc = Document::parse(xml).map_err(|e| ConfigError::Xml(e.to_string()))?;
        let root = doc.root_element();
        let root_element = root.tag_name().name().to_string();

        let mut warnings = Vec::new();
        if !root_element.eq_ignore_ascii_case("game") {
            warnings.push(format!(
                "unexpected root element <{root_element}> (schema expects <Game>); \
                 parsing anyway — this may be an ERA/legacy or non-GDK manifest"
            ));
        }

        let config_version = root
            .attribute("configVersion")
            .and_then(|v| v.parse().ok())
            .inspect(|v| {
                if *v > 1 {
                    warnings.push(format!("configVersion={v} is outside the schema range 0..=1"));
                }
            });

        // ---- <Identity> --------------------------------------------------------
        let identity = find_child(root, "Identity").ok_or_else(|| {
            ConfigError::Malformed("no <Identity> element (Name/Publisher/Version)".into())
        })?;

        let name = identity
            .attribute("Name")
            .map(str::to_string)
            .ok_or_else(|| ConfigError::Malformed("<Identity> has no Name attribute".into()))?;
        let publisher = identity
            .attribute("Publisher")
            .map(str::to_string)
            .ok_or_else(|| ConfigError::Malformed("<Identity> has no Publisher attribute".into()))?;

        let version_explicit = identity.attribute("Version").is_some();
        let version = match identity.attribute("Version") {
            Some(v) => VersionQuad::parse(v).unwrap_or_else(|| {
                warnings.push(format!("<Identity Version=\"{v}\" /> is not a valid version quad; using 1.0.0.0"));
                VersionQuad::DEFAULT
            }),
            None => VersionQuad::DEFAULT,
        };
        if version == VersionQuad(0, 0, 0, 0) {
            warnings.push(
                "Identity Version is 0.0.0.0 — packaging rejects this \
                 (E_GAMEPACKAGE_CONFIG_ZERO_VERSION)"
                    .into(),
            );
        }
        let resource_id = identity.attribute("ResourceId").map(str::to_string);

        // ---- Xbox Live / store identity ----------------------------------------
        let title_id = child_text(root, "TitleId").map(str::to_string);
        if let Some(t) = &title_id {
            if !is_hex(t, 8) {
                warnings.push(format!("TitleId '{t}' is not 8 hex characters"));
            }
            if t.eq_ignore_ascii_case("FFFFFFFF") {
                warnings.push(
                    "TitleId is FFFFFFFF — the Visual Studio template placeholder, not a real \
                     Partner Center id"
                        .into(),
                );
            }
        }
        let msa_app_id = child_text(root, "MSAAppId").map(str::to_string);
        if let Some(m) = &msa_app_id {
            let ok = is_hex(m, 16)
                || (m.len() == 36
                    && m.bytes().enumerate().all(|(i, b)| {
                        b.is_ascii_hexdigit() || matches!(b, b'-' if matches!(i, 8 | 13 | 18 | 23))
                    }));
            if !ok {
                warnings.push(format!("MSAAppId '{m}' is neither 16 hex chars nor a GUID"));
            }
            if m.chars().all(|c| c == '0') {
                warnings.push("MSAAppId is all zeros — template placeholder".into());
            }
        }
        let store_id = child_text(root, "StoreId").map(str::to_string);
        if let Some(s) = &store_id {
            if s.len() != 12
                || !s
                    .chars()
                    .all(|c| "0123456789bcdfghjklmnpqrstvwxzBCDFGHJKLMNPQRSTVWXZ".contains(c))
            {
                warnings.push(format!("StoreId '{s}' does not match the 12-char store-id charset"));
            }
        }

        // ---- Executables / device family ---------------------------------------
        let mut executables = Vec::new();
        if let Some(list) = find_child(root, "ExecutableList") {
            for n in list.children().filter(|n| n.is_element()) {
                if !n.tag_name().name().eq_ignore_ascii_case("executable") {
                    continue;
                }
                executables.push(Executable {
                    name: n.attribute("Name").unwrap_or_default().to_string(),
                    target_device_family: n.attribute("TargetDeviceFamily").map(str::to_string),
                    id: n.attribute("Id").map(str::to_string),
                    is_dev_only: n.attribute("IsDevOnly").map(parse_bool).unwrap_or(false),
                });
            }
        }
        for e in &executables {
            if let Some(f) = &e.target_device_family {
                if !matches!(f.as_str(), "XboxOne" | "Scarlett" | "PC") {
                    warnings.push(format!(
                        "Executable '{}' has unknown TargetDeviceFamily '{f}'",
                        e.name
                    ));
                }
            }
        }

        // ---- Shell visuals ------------------------------------------------------
        let shell = find_child(root, "ShellVisuals");
        let display_name = shell
            .and_then(|n| n.attribute("DefaultDisplayName"))
            .map(str::to_string);
        let publisher_display_name = shell
            .and_then(|n| n.attribute("PublisherDisplayName"))
            .map(str::to_string);

        // ---- Virtual machine / console config ----------------------------------
        let mut vm = VirtualMachine::default();
        if let Some(v) = find_child(root, "VirtualMachine") {
            vm.series_x = child_text(v, "XboxAnacondaTitleMemory").map(str::to_string);
            vm.series_s = child_text(v, "XboxLockhartTitleMemory").map(str::to_string);
            vm.xbox_one_x = child_text(v, "XboxOneXTitleMemory").map(str::to_string);
            vm.smt_enabled = child_text(v, "SMTEnabled").map(parse_bool);
            vm.requires_era_shim = child_text(v, "RequiresEraShim").map(parse_bool);
            vm.xbox_compatibility = child_text(v, "XboxCompatibility").map(str::to_string);
        }

        // ---- Misc ---------------------------------------------------------------
        let game_os_raw = child_text(root, "GameOsVersion");
        let game_os_version = game_os_raw.and_then(VersionQuad::parse);
        if game_os_raw.is_some() && game_os_version.is_none() {
            warnings.push(format!(
                "<GameOsVersion>{}</GameOsVersion> is not a version quad",
                game_os_raw.unwrap()
            ));
        }

        let persistent_local_storage_mb = find_child(root, "PersistentLocalStorage")
            .and_then(|n| child_text(n, "SizeMB"))
            .and_then(|v| v.parse().ok());

        let mut content_id_override = None;
        let mut ekbid_override = None;
        if let Some(dev) = find_child(root, "DevelopmentOnly") {
            content_id_override = child_text(dev, "ContentIdOverride").map(str::to_string);
            ekbid_override = child_text(dev, "EKBIDOverride").map(str::to_string);
            if content_id_override.is_some() || ekbid_override.is_some() {
                warnings.push(
                    "DevelopmentOnly overrides present — this config came from a dev kit, \
                     retail package ids will differ"
                        .into(),
                );
            }
        }

        // ---- Architecture ---------------------------------------------------------
        let mut architecture = "x64".to_string(); // console GDK titles are x64
        if let Some(desktop) = find_child(root, "DesktopRegistration") {
            if let Some(arch) = child_text(desktop, "ProcessorArchitecture") {
                if arch.eq_ignore_ascii_case("x86") || arch.eq_ignore_ascii_case("x64") {
                    architecture = arch.to_ascii_lowercase();
                } else {
                    warnings.push(format!("unknown ProcessorArchitecture '{arch}'"));
                }
            }
        }

        if !publisher.starts_with("CN=") && !publisher.starts_with("cn=") {
            warnings.push(format!(
                "Publisher '{publisher}' is not a CN= distinguished name"
            ));
        }

        Ok(GameConfig {
            config_version,
            root_element,
            name,
            publisher,
            version,
            version_explicit,
            resource_id,
            architecture,
            title_id,
            msa_app_id,
            store_id,
            game_os_version,
            executables,
            display_name,
            publisher_display_name,
            virtual_machine: vm,
            requires_xbox_live: child_text(root, "RequiresXboxLive").map(parse_bool),
            advanced_user_model: child_text(root, "AdvancedUserModel").map(parse_bool),
            persistent_local_storage_mb,
            content_id_override,
            ekbid_override,
            warnings,
        })
    }

    /// The `CN=` value of the publisher distinguished name. Handles
    /// `CN="Quoted, Name"` and `CN=Unquoted, O=Other` forms. Returns `None` when the
    /// string has no CN component.
    pub fn publisher_cn(&self) -> Option<&str> {
        // Scan RDNs (separated by ", ") quote-aware: CN need not be first, its value
        // may be quoted and contain commas, and casing of "CN" varies.
        let s = &self.publisher;
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            // Attribute type up to '='
            let start = i;
            while i < b.len() && b[i] != b'=' {
                i += 1;
            }
            if i >= b.len() {
                return None;
            }
            let attr = &s[start..i];
            i += 1; // skip '='
            let value;
            if b.get(i) == Some(&b'"') {
                // Quoted value: runs to the closing quote.
                i += 1;
                let vstart = i;
                while i < b.len() && b[i] != b'"' {
                    i += 1;
                }
                value = &s[vstart..i];
                if i < b.len() {
                    i += 1; // skip closing quote
                }
            } else {
                // Unquoted value: ends at the next ','.
                let vstart = i;
                while i < b.len() && b[i] != b',' {
                    i += 1;
                }
                value = s[vstart..i].trim_end();
            }
            if attr.trim().eq_ignore_ascii_case("CN") {
                return Some(value);
            }
            // Advance past optional spaces to the next RDN separator.
            while i < b.len() && b[i] == b' ' {
                i += 1;
            }
            if b.get(i) == Some(&b',') {
                i += 1;
            }
        }
        None
    }

    /// Device families declared by the executables, de-duplicated.
    pub fn device_families(&self) -> Vec<&str> {
        let mut seen: Vec<&str> = Vec::new();
        for e in &self.executables {
            if let Some(f) = e.target_device_family.as_deref() {
                if !seen.contains(&f) {
                    seen.push(f);
                }
            }
        }
        seen
    }

    /// Best guess at the title's console generation from declared device families.
    pub fn generation(&self) -> Generation {
        let families = self.device_families();
        if families.contains(&"Scarlett") {
            Generation::Series
        } else if families.contains(&"XboxOne") {
            Generation::XboxOne
        } else if families.contains(&"PC") {
            Generation::Pc
        } else {
            Generation::Unknown
        }
    }

    /// The executable that represents the game itself (Id="Game", else first
    /// non-dev-only, else first).
    pub fn primary_executable(&self) -> Option<&Executable> {
        self.executables
            .iter()
            .find(|e| e.id.as_deref() == Some("Game"))
            .or_else(|| self.executables.iter().find(|e| !e.is_dev_only))
            .or_else(|| self.executables.first())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Generation {
    Series,
    XboxOne,
    Pc,
    Unknown,
}

impl std::fmt::Display for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Generation::Series => write!(f, "Xbox Series X|S (Scarlett)"),
            Generation::XboxOne => write!(f, "Xbox One"),
            Generation::Pc => write!(f, "PC"),
            Generation::Unknown => write!(f, "unknown"),
        }
    }
}

// ---- helpers -----------------------------------------------------------------

/// Find a child element by local name (case-insensitive, namespace-agnostic).
fn find_child<'q, 'i>(node: Node<'q, 'i>, name: &str) -> Option<Node<'q, 'i>> {
    node.children()
        .filter(|n| n.is_element())
        .find(|n| n.tag_name().name().eq_ignore_ascii_case(name))
}

/// Text content of a child element, trimmed; `None` if absent or whitespace-only.
fn child_text<'q, 'i>(node: Node<'q, 'i>, name: &str) -> Option<&'q str> {
    find_child(node, name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

fn parse_bool(s: &str) -> bool {
    matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes")
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sample config from Microsoft's official schema documentation.
    const SAMPLE: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Game configVersion="1">
    <Identity Name="41336PublisherName.ExampleGame" Publisher="CN=A4954634-DF4B-47C7-AB70-D3215D246AF1" Version="1.6.0.0"/>
    <GameOsVersion>10.0.19041.0</GameOsVersion>
    <MediaCapture>
        <GameDVRSystemComponent>true</GameDVRSystemComponent>
        <BlockBroadcast>0</BlockBroadcast>
        <BlockGameDVR>0</BlockGameDVR>
    </MediaCapture>
    <PersistentLocalStorage>
        <SizeMB>322</SizeMB>
    </PersistentLocalStorage>
    <MSAAppId>0000000000000000</MSAAppId>
    <TitleId>1234ABCD</TitleId>
    <StoreId>9NZTKMP36L8J</StoreId>
    <RelatedProducts>
        <RelatedProduct>9NZTKMP36L8J</RelatedProduct>
    </RelatedProducts>
    <VirtualMachine>
        <XboxLockhartTitleMemory>Standard</XboxLockhartTitleMemory>
        <XboxAnacondaTitleMemory>Advanced</XboxAnacondaTitleMemory>
        <SMTEnabled>true</SMTEnabled>
    </VirtualMachine>
    <MSAFullTrust>false</MSAFullTrust>
    <ExecutableList>
        <Executable Name="ExampleGame.exe" TargetDeviceFamily="Scarlett" Id="Game" IsDevOnly="false"/>
        <Executable Name="ExampleGame_Debug.exe" IsDevOnly="true"/>
    </ExecutableList>
    <ShellVisuals DefaultDisplayName="Example Game" PublisherDisplayName="Example Publisher"/>
    <Resources>
        <Resource Language="en-us"/>
    </Resources>
    <RequiresXboxLive>false</RequiresXboxLive>
</Game>"#;

    #[test]
    fn parses_official_sample() {
        let c = GameConfig::parse(SAMPLE).unwrap();
        assert_eq!(c.config_version, Some(1));
        assert_eq!(c.name, "41336PublisherName.ExampleGame");
        assert_eq!(c.version.to_string(), "1.6.0.0");
        assert!(c.version_explicit);
        assert_eq!(c.title_id.as_deref(), Some("1234ABCD"));
        assert_eq!(c.msa_app_id.as_deref(), Some("0000000000000000"));
        assert_eq!(c.store_id.as_deref(), Some("9NZTKMP36L8J"));
        assert_eq!(c.game_os_version, Some(VersionQuad(10, 0, 19041, 0)));
        assert_eq!(c.display_name.as_deref(), Some("Example Game"));
        assert_eq!(c.persistent_local_storage_mb, Some(322));
        assert_eq!(c.requires_xbox_live, Some(false));
        assert_eq!(c.virtual_machine.series_x.as_deref(), Some("Advanced"));
        assert_eq!(c.virtual_machine.series_s.as_deref(), Some("Standard"));
        assert_eq!(c.virtual_machine.smt_enabled, Some(true));
        assert_eq!(c.generation(), Generation::Series);
        assert_eq!(c.primary_executable().unwrap().name, "ExampleGame.exe");
        assert_eq!(c.architecture, "x64");
        // Placeholder detection: all-zero MSAAppId warned; TitleId 1234ABCD is fine.
        assert!(c
            .warnings
            .iter()
            .any(|w| w.contains("MSAAppId is all zeros")));
        assert!(!c.warnings.iter().any(|w| w.contains("FFFFFFFF")));
    }

    #[test]
    fn publisher_cn_extraction() {
        let mk = |p: &str| {
            GameConfig::parse(&format!(
                r#"<Game configVersion="0"><Identity Name="A.B" Publisher="{p}"/></Game>"#
            ))
            .unwrap()
        };
        assert_eq!(mk("CN=Microsoft Corporation").publisher_cn(), Some("Microsoft Corporation"));
        // Quoted CN values use &quot; inside the XML attribute.
        assert_eq!(
            mk("CN=&quot;Microsoft Gaming&quot;, O=Microsoft").publisher_cn(),
            Some("Microsoft Gaming")
        );
        assert_eq!(mk("O=Someone, CN=Real Name").publisher_cn(), Some("Real Name"));
        assert_eq!(mk("CN=Guid-Publisher").publisher_cn(), Some("Guid-Publisher"));
    }

    #[test]
    fn version_defaults_and_resource_id() {
        let c = GameConfig::parse(
            r#"<Game configVersion="1"><Identity Name="A.B" Publisher="CN=X"
               ResourceId="Mobile"/></Game>"#,
        )
        .unwrap();
        assert_eq!(c.version, VersionQuad::DEFAULT);
        assert!(!c.version_explicit);
        assert_eq!(c.resource_id.as_deref(), Some("Mobile"));
    }

    #[test]
    fn placeholder_and_malformed_detection() {
        let c = GameConfig::parse(
            r#"<Game configVersion="1"><Identity Name="A.B" Publisher="CN=X" Version="0.0.0.0"/>
               <TitleId>FFFFFFFF</TitleId></Game>"#,
        )
        .unwrap();
        assert!(c.warnings.iter().any(|w| w.contains("0.0.0.0")));
        assert!(c
            .warnings
            .iter()
            .any(|w| w.contains("template placeholder")));

        assert!(GameConfig::parse("<Game configVersion=\"1\"><Nope/></Game>").is_err());
        assert!(GameConfig::parse("<Game><Identity Name=\"A\" Publisher=\"CN=B\"").is_err());
    }

    #[test]
    fn legacy_root_element_warns_but_parses() {
        let c = GameConfig::parse(
            r#"<Configuration><Identity Name="A.B" Publisher="CN=X"/></Configuration>"#,
        )
        .unwrap();
        assert_eq!(c.name, "A.B");
        assert!(c
            .warnings
            .iter()
            .any(|w| w.contains("unexpected root element")));
        assert_eq!(c.generation(), Generation::Unknown);
    }

    #[test]
    fn xbox_one_bc_title_and_pc_arch() {
        let c = GameConfig::parse(
            r#"<Game configVersion="0"><Identity Name="A.B" Publisher="CN=X"/>
               <ExecutableList>
                 <Executable Name="Game.exe" TargetDeviceFamily="XboxOne" Id="Game"/>
               </ExecutableList>
               <VirtualMachine><XboxCompatibility>Scarlett</XboxCompatibility></VirtualMachine>
               </Game>"#,
        )
        .unwrap();
        assert_eq!(c.generation(), Generation::XboxOne);
        assert_eq!(
            c.virtual_machine.xbox_compatibility.as_deref(),
            Some("Scarlett")
        );
    }

    #[test]
    fn version_quad_parsing() {
        assert_eq!(VersionQuad::parse("1.2.3.4"), Some(VersionQuad(1, 2, 3, 4)));
        assert_eq!(VersionQuad::parse("65535.0.0.65535"), Some(VersionQuad(65535, 0, 0, 65535)));
        assert_eq!(VersionQuad::parse("1.2.3"), None);
        assert_eq!(VersionQuad::parse("1.2.3.4.5"), None);
        assert_eq!(VersionQuad::parse("1.2.x.4"), None);
        assert_eq!(VersionQuad::parse("65536.0.0.0"), None);
        assert_eq!(VersionQuad::parse(""), None);
    }
}