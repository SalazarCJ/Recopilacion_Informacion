//! Estado de la TUI y manejo de teclas. Sin E/S: cada tecla devuelve una [`Action`] que
//! ejecuta el bucle de [`super::run`], lo que permite probar la lógica sin terminal.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::core::config::{
    DEFAULT_CONCURRENCY, DEFAULT_MAX_HOSTS, DEFAULT_RATE, DEFAULT_TIMEOUT_MS, ScanConfig,
};
use crate::core::model::{Finding, ScanReport};
use crate::storage::AuditSummary;

/// Vistas del panel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// Resumen, objetivo y progreso.
    Dashboard,
    /// Hosts descubiertos.
    Devices,
    /// Puertos abiertos.
    Ports,
    /// Servicios identificados.
    Services,
    /// Hallazgos con detalle.
    Risks,
    /// Auditorías guardadas.
    History,
    /// Parámetros del escaneo.
    Settings,
}

impl View {
    /// Todas las vistas, en el orden de las pestañas.
    pub const ALL: [Self; 7] = [
        Self::Dashboard,
        Self::Devices,
        Self::Ports,
        Self::Services,
        Self::Risks,
        Self::History,
        Self::Settings,
    ];

    /// Título de la pestaña.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Dashboard => "Panel",
            Self::Devices => "Dispositivos",
            Self::Ports => "Puertos",
            Self::Services => "Servicios",
            Self::Risks => "Riesgos",
            Self::History => "Historial",
            Self::Settings => "Configuración",
        }
    }

    fn index(self) -> usize {
        Self::ALL.iter().position(|v| *v == self).unwrap_or(0)
    }
}

/// Perfiles de operación (los mismos que los comandos de la CLI).
pub const PROFILES: [&str; 4] = ["scan", "ports", "services", "audit"];

/// Campos editables de la configuración.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// Perfil.
    Profile,
    /// Top de puertos.
    TopPorts,
    /// Concurrencia.
    Concurrency,
    /// Timeout (ms).
    Timeout,
    /// Velocidad (conexiones/s).
    Rate,
    /// Máximo de hosts.
    MaxHosts,
    /// Archivo de alcance.
    Scope,
}

impl Field {
    /// Campos en orden de presentación.
    pub const ALL: [Self; 7] = [
        Self::Profile,
        Self::TopPorts,
        Self::Concurrency,
        Self::Timeout,
        Self::Rate,
        Self::MaxHosts,
        Self::Scope,
    ];

    /// Etiqueta.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Profile => "Perfil",
            Self::TopPorts => "Top de puertos",
            Self::Concurrency => "Concurrencia",
            Self::Timeout => "Timeout (ms)",
            Self::Rate => "Velocidad (conexiones/s)",
            Self::MaxHosts => "Máximo de hosts",
            Self::Scope => "Archivo de alcance",
        }
    }
}

/// Parámetros configurables desde la TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Índice en [`PROFILES`].
    pub profile: usize,
    /// Top de puertos.
    pub top_ports: usize,
    /// Concurrencia.
    pub concurrency: usize,
    /// Timeout (ms).
    pub timeout_ms: u64,
    /// Velocidad.
    pub rate: u32,
    /// Máximo de hosts.
    pub max_hosts: u32,
    /// Archivo de alcance (vacío = redes privadas).
    pub scope: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            profile: 0,
            top_ports: crate::core::ports::DEFAULT_TOP_PORTS,
            concurrency: DEFAULT_CONCURRENCY,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            rate: DEFAULT_RATE,
            max_hosts: DEFAULT_MAX_HOSTS,
            scope: String::new(),
        }
    }
}

impl Settings {
    /// Perfil seleccionado.
    #[must_use]
    pub fn profile_name(&self) -> &'static str {
        PROFILES[self.profile % PROFILES.len()]
    }

    /// Valor de un campo como texto.
    #[must_use]
    pub fn value(&self, field: Field) -> String {
        match field {
            Field::Profile => self.profile_name().to_owned(),
            Field::TopPorts => self.top_ports.to_string(),
            Field::Concurrency => self.concurrency.to_string(),
            Field::Timeout => self.timeout_ms.to_string(),
            Field::Rate => self.rate.to_string(),
            Field::MaxHosts => self.max_hosts.to_string(),
            Field::Scope if self.scope.is_empty() => "(redes privadas por defecto)".to_owned(),
            Field::Scope => self.scope.clone(),
        }
    }

    /// Asigna un campo desde texto; la validación de rangos la hace [`ScanConfig::new`].
    ///
    /// # Errors
    ///
    /// Mensaje para el usuario si el texto no es un número válido.
    pub fn set(&mut self, field: Field, text: &str) -> Result<(), String> {
        let text = text.trim();
        let number = || -> Result<u64, String> {
            text.parse::<u64>()
                .map_err(|_| format!("«{text}» no es un número válido"))
        };
        let narrow = |n: u64| u32::try_from(n).map_err(|_| format!("{n} es demasiado grande"));
        match field {
            Field::Profile => {
                self.profile = PROFILES
                    .iter()
                    .position(|p| *p == text)
                    .ok_or_else(|| format!("perfil desconocido: {text}"))?;
            }
            Field::TopPorts => {
                let n = usize::try_from(number()?).map_err(|e| e.to_string())?;
                if !(1..=65_535).contains(&n) {
                    return Err("el top de puertos debe estar entre 1 y 65535".into());
                }
                self.top_ports = n;
            }
            Field::Concurrency => {
                self.concurrency = usize::try_from(number()?).map_err(|e| e.to_string())?
            }
            Field::Timeout => self.timeout_ms = number()?,
            Field::Rate => self.rate = narrow(number()?)?,
            Field::MaxHosts => self.max_hosts = narrow(number()?)?,
            Field::Scope => text.clone_into(&mut self.scope),
        }
        ScanConfig::new(self.concurrency, self.timeout_ms, self.rate, self.max_hosts)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

/// Modo de entrada de teclado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Navegación.
    Normal,
    /// Editando el objetivo.
    EditTarget,
    /// Editando un campo de configuración.
    EditField(Field),
}

/// Efecto que debe ejecutar el bucle principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Nada.
    None,
    /// Iniciar una operación con el objetivo y la configuración actuales.
    StartScan,
    /// Cancelar la operación en curso.
    CancelScan,
    /// Cargar una auditoría del historial.
    LoadAudit(i64),
    /// Recargar el historial.
    RefreshHistory,
    /// Salir.
    Quit,
}

/// Estado completo de la TUI.
#[derive(Debug, Clone)]
pub struct App {
    /// Vista activa.
    pub view: View,
    /// Modo de entrada.
    pub mode: Mode,
    /// Objetivos (como en `--target`, separados por comas).
    pub target: String,
    /// Búfer de edición.
    pub input: String,
    /// Configuración.
    pub settings: Settings,
    /// Informe mostrado.
    pub report: Option<ScanReport>,
    /// Identificador del informe en el historial.
    pub report_id: Option<i64>,
    /// Auditorías guardadas.
    pub history: Vec<AuditSummary>,
    /// Fila seleccionada en la vista activa.
    pub selected: usize,
    /// Hay una operación en curso.
    pub scanning: bool,
    /// Mensaje de estado.
    pub status: String,
    /// Hay historial disponible.
    pub has_store: bool,
}

impl App {
    /// Estado inicial.
    #[must_use]
    pub fn new(target: String, has_store: bool) -> Self {
        Self {
            view: View::Dashboard,
            mode: Mode::Normal,
            target,
            input: String::new(),
            settings: Settings::default(),
            report: None,
            report_id: None,
            history: Vec::new(),
            selected: 0,
            scanning: false,
            status: "Pulse «e» para indicar el objetivo y «s» para iniciar. «?» muestra la ayuda en la barra inferior.".into(),
            has_store,
        }
    }

    /// Hallazgos del informe actual.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        self.report.as_ref().map_or(&[], |r| r.findings.as_slice())
    }

    /// Número de filas de la vista activa (para acotar la selección).
    #[must_use]
    pub fn row_count(&self) -> usize {
        let report = self.report.as_ref();
        match self.view {
            View::Dashboard => 0,
            View::Devices => report.map_or(0, |r| r.hosts.len()),
            View::Ports | View::Services => report.map_or(0, ScanReport::open_port_count),
            View::Risks => self.findings().len(),
            View::History => self.history.len(),
            View::Settings => Field::ALL.len(),
        }
    }

    /// Procesa una tecla.
    pub fn handle_key(&mut self, key: KeyEvent) -> Action {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Action::Quit;
        }
        match self.mode {
            Mode::Normal => self.normal_key(key),
            Mode::EditTarget | Mode::EditField(_) => self.edit_key(key),
        }
    }

    fn normal_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Char('q') => return Action::Quit,
            KeyCode::Tab | KeyCode::Right => self.switch(1),
            KeyCode::BackTab | KeyCode::Left => self.switch(View::ALL.len() - 1),
            KeyCode::Char(c @ '1'..='7') => {
                let index = usize::from(c as u8 - b'1');
                self.set_view(View::ALL[index]);
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.selected = (self.selected + 1).min(self.row_count().saturating_sub(1));
            }
            KeyCode::Up | KeyCode::Char('k') => self.selected = self.selected.saturating_sub(1),
            KeyCode::Char('e' | '/') => {
                self.mode = Mode::EditTarget;
                self.input.clone_from(&self.target);
            }
            KeyCode::Char('s') if !self.scanning => {
                if self.target.trim().is_empty() {
                    self.status = "Indique primero un objetivo (tecla «e»).".into();
                } else {
                    return Action::StartScan;
                }
            }
            KeyCode::Char('s') => self.status = "Ya hay una operación en curso.".into(),
            KeyCode::Char('c') if self.scanning => return Action::CancelScan,
            KeyCode::Char('p') => {
                self.settings.profile = (self.settings.profile + 1) % PROFILES.len()
            }
            KeyCode::Char('r') if self.view == View::History => return Action::RefreshHistory,
            KeyCode::Enter => return self.enter(),
            KeyCode::Char('?') => {
                self.status =
                    "Tab/1-7 vistas · ↑↓ seleccionar · e objetivo · p perfil · s iniciar · \
                               c cancelar · Enter cargar/editar · q salir"
                        .into();
            }
            _ => {}
        }
        Action::None
    }

    fn enter(&mut self) -> Action {
        match self.view {
            View::History => self
                .history
                .get(self.selected)
                .map_or(Action::None, |audit| Action::LoadAudit(audit.id)),
            View::Settings => {
                if let Some(field) = Field::ALL.get(self.selected).copied() {
                    if field == Field::Profile {
                        self.settings.profile = (self.settings.profile + 1) % PROFILES.len();
                    } else {
                        self.mode = Mode::EditField(field);
                        self.input = if field == Field::Scope {
                            self.settings.scope.clone()
                        } else {
                            self.settings.value(field)
                        };
                    }
                }
                Action::None
            }
            View::Dashboard if !self.scanning && !self.target.trim().is_empty() => {
                Action::StartScan
            }
            _ => Action::None,
        }
    }

    fn edit_key(&mut self, key: KeyEvent) -> Action {
        match key.code {
            KeyCode::Esc => {
                self.mode = Mode::Normal;
                self.input.clear();
            }
            KeyCode::Enter => {
                let text = std::mem::take(&mut self.input);
                match self.mode {
                    Mode::EditTarget => {
                        self.target = text.trim().to_owned();
                        self.status = format!("Objetivo: {}", self.target);
                    }
                    Mode::EditField(field) => {
                        let previous = self.settings.clone();
                        match self.settings.set(field, &text) {
                            Ok(()) => self.status = format!("{} actualizado.", field.label()),
                            Err(err) => {
                                self.settings = previous;
                                self.status = format!("Valor no válido: {err}");
                            }
                        }
                    }
                    Mode::Normal => {}
                }
                self.mode = Mode::Normal;
            }
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Char(c) if self.input.chars().count() < 256 && !c.is_control() => {
                self.input.push(c)
            }
            _ => {}
        }
        Action::None
    }

    fn switch(&mut self, offset: usize) {
        let next = (self.view.index() + offset) % View::ALL.len();
        self.set_view(View::ALL[next]);
    }

    fn set_view(&mut self, view: View) {
        self.view = view;
        self.selected = 0;
    }

    /// Muestra un informe recién obtenido o cargado.
    pub fn show_report(&mut self, report: ScanReport, id: Option<i64>) {
        self.report = Some(report);
        self.report_id = id;
        self.selected = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::{KeyEventKind, KeyEventState};

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            app.handle_key(key(KeyCode::Char(c)));
        }
    }

    #[test]
    fn navegacion_entre_vistas() {
        let mut app = App::new(String::new(), true);
        app.handle_key(key(KeyCode::Tab));
        assert_eq!(app.view, View::Devices);
        app.handle_key(key(KeyCode::BackTab));
        app.handle_key(key(KeyCode::BackTab));
        assert_eq!(app.view, View::Settings);
        app.handle_key(key(KeyCode::Char('5')));
        assert_eq!(app.view, View::Risks);
    }

    #[test]
    fn editar_objetivo_e_iniciar() {
        let mut app = App::new(String::new(), true);
        assert_eq!(
            app.handle_key(key(KeyCode::Char('s'))),
            Action::None,
            "sin objetivo"
        );
        app.handle_key(key(KeyCode::Char('e')));
        type_text(&mut app, "192.168.1.0/24x");
        app.handle_key(key(KeyCode::Backspace));
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.target, "192.168.1.0/24");
        assert_eq!(app.mode, Mode::Normal);
        assert_eq!(app.handle_key(key(KeyCode::Char('s'))), Action::StartScan);
        app.scanning = true;
        assert_eq!(app.handle_key(key(KeyCode::Char('s'))), Action::None);
        assert_eq!(app.handle_key(key(KeyCode::Char('c'))), Action::CancelScan);
    }

    #[test]
    fn escape_descarta_la_edicion() {
        let mut app = App::new("10.0.0.1".into(), true);
        app.handle_key(key(KeyCode::Char('e')));
        type_text(&mut app, "basura");
        app.handle_key(key(KeyCode::Esc));
        assert_eq!(app.target, "10.0.0.1");
    }

    #[test]
    fn la_q_en_edicion_es_texto() {
        let mut app = App::new(String::new(), true);
        app.handle_key(key(KeyCode::Char('e')));
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Action::None);
        assert_eq!(app.input, "q");
    }

    #[test]
    fn configuracion_validada() {
        let mut app = App::new(String::new(), true);
        app.handle_key(key(KeyCode::Char('7')));
        app.handle_key(key(KeyCode::Down));
        app.handle_key(key(KeyCode::Down)); // Concurrencia
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.mode, Mode::EditField(Field::Concurrency));
        app.input.clear();
        type_text(&mut app, "999999");
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(
            app.settings.concurrency, DEFAULT_CONCURRENCY,
            "fuera de rango se descarta"
        );
        assert!(app.status.contains("no válido"));

        app.handle_key(key(KeyCode::Enter));
        app.input.clear();
        type_text(&mut app, "64");
        app.handle_key(key(KeyCode::Enter));
        assert_eq!(app.settings.concurrency, 64);
    }

    #[test]
    fn perfil_ciclico() {
        let mut app = App::new(String::new(), true);
        for expected in ["ports", "services", "audit", "scan"] {
            app.handle_key(key(KeyCode::Char('p')));
            assert_eq!(app.settings.profile_name(), expected);
        }
    }

    #[test]
    fn salir() {
        let mut app = App::new(String::new(), true);
        assert_eq!(app.handle_key(key(KeyCode::Char('q'))), Action::Quit);
        let ctrl_c = KeyEvent {
            modifiers: KeyModifiers::CONTROL,
            ..key(KeyCode::Char('c'))
        };
        assert_eq!(app.handle_key(ctrl_c), Action::Quit);
    }
}
