 // ================================================================
//  SISTEMA INTELIGENTE DE IRRIGAÇÃO IoT — ESP32
//  Versão: 2.0 | Arquitectura: Modular + Máquina de Estados
// ================================================================
//  GPIO MAP:
//   DS3231 RTC   → SDA 21 / SCL 22
//   DHT11        → 16
//   Solo A (ADC) → 34    Power Solo A → 25
//   Solo B (ADC) → 35    Power Solo B → 26
//   Chuva analog → 32    Chuva digital→ 27
//   Relé segurança → 18  Relé bomba   → 19
//   LED verde → 13  LED azul → 14
//   LED vermelho→17  LED amarelo→ 23
//   Sensor nível → 33
// ================================================================

// ─── BIBLIOTECAS ─────────────────────────────────────────────
#include <WiFi.h>
#include <WebServer.h>
#include <NTPClient.h>
#include <WiFiUdp.h>
#include <Wire.h>
#include <RTClib.h>
#include <DHT.h>
#include <Preferences.h>
#include <esp_task_wdt.h>

// ─── CREDENCIAIS WI-FI ───────────────────────────────────────
const char* WIFI_SSID = "mbala";
const char* WIFI_PASS = "356102020";

// ─── PINOS ───────────────────────────────────────────────────
#define PIN_DHT           16
#define PIN_SOLO_A        34
#define PIN_SOLO_B        35
#define PIN_PWR_SOLO_A    25
#define PIN_PWR_SOLO_B    26
#define PIN_CHUVA_ANA     32
#define PIN_CHUVA_DIG     33
#define PIN_RELE_SEG      18
#define PIN_RELE_BOMBA    19
#define PIN_LED_VERDE     13
#define PIN_LED_AZUL      14
#define PIN_LED_VERMELHO  17
#define PIN_LED_AMARELO   27
//#define PIN_NIVEL         33
bool PIN_NIVEL = true;

// ─── DEFINIÇÕES ──────────────────────────────────────────────
#define DHTTYPE           DHT11
#define WDT_TIMEOUT_S     30
#define RELAY_ON          LOW
#define RELAY_OFF         HIGH
#define LED_ON            HIGH
#define LED_OFF           LOW
#define LOG_MAX           25
#define MANUTENCAO_MAX_MS 300000UL  // 5 minutos

// ─── MÁQUINA DE ESTADOS ──────────────────────────────────────
enum Estado {
  BOOT,
  IDLE,
  AGUARDANDO_HORARIO,
  VERIFICANDO_CONDICOES,
  IRRIGANDO,
  PAUSADO_CHUVA,
  SOLO_IDEAL,
  MODO_MANUAL,
  MODO_MANUTENCAO,
  RESERVATORIO_VAZIO,
  ERRO_SENSOR,
  TIMEOUT_SEGURANCA
};

const char* nomeEstado[] = {
  "BOOT", "IDLE", "AGUARDANDO HORÁRIO", "VERIFICANDO CONDIÇÕES",
  "IRRIGANDO", "PAUSADO (CHUVA)", "SOLO IDEAL", "MODO MANUAL",
  "MANUTENÇÃO", "RESERVATÓRIO VAZIO", "ERRO SENSOR", "TIMEOUT SEGURANÇA"
};

Estado estadoAtual = BOOT;
// ─── OBJECTOS ─────────────────
DHT        dht(PIN_DHT, DHTTYPE);
RTC_DS3231 rtc;
WebServer  server(80);
WiFiUDP    ntpUDP;
NTPClient  timeClient(ntpUDP, "pool.ntp.org", 3600, 3600000);
Preferences prefs;

// ─── DADOS DOS SENSORES ────────
struct Sensores {
  float temperatura   = 0;
  float humidade_ar   = 0;
  int   solo_a        = 0;
  int   solo_b        = 0;
  int   solo_media    = 0;
  int   chuva_ana     = 0;
  bool  chuva_dig     = false;
  bool  chuva_valida  = false;
  bool  nivel_ok      = true;
  bool  dht_ok        = false;
  bool  solo_ok       = false;
};
Sensores sens;

// ─── CONFIGURAÇÕES (NVS) ────────
struct Config {
  int  solo_min         = 30;
  int  solo_max         = 42;
  int  chuva_threshold  = 1500;
  int  chuva_tempo_s    = 10;
  int  rega_hora_ini    = 18;
  int  rega_hora_fim    = 22;
  int  rega_duracao_max = 600;
  bool dias[7]          = {true, false, false, false, false, true, true};
};
Config cfg;

// ─── ESTADO GLOBAL ───────────────────────────────────────────
bool irrigacao_ativa  = false;
bool bomba_manual     = false;
bool modo_manutencao  = false;

unsigned long t_ultima_leitura   = 0;
unsigned long t_chuva_detectada  = 0;
unsigned long t_irrigacao_inicio = 0;
unsigned long t_manutencao_ini   = 0;

// ─── LOG ─────────────────────────────────────────────────────
String logBuffer[LOG_MAX];
int    logIdx = 0;

// ================================================================
//  MÓDULO: AUTENTICAÇÃO — Variáveis globais
// ================================================================
String authSenhaHash  = "";   // Hash da senha guardada em NVS
String authSessaoToken = "";  // Token de sessão activo (RAM)

// Hash simples djb2 com salt — não requer bibliotecas externas
String authHash(const String& senha) {
  uint32_t h = 5381;
  for (int i = 0; i < (int)senha.length(); i++) {
    h = ((h << 5) + h) ^ (uint8_t)senha[i];
  }
  h ^= 0xA3F1C8D2UL; // salt fixo
  char buf[9];
  snprintf(buf, sizeof(buf), "%08X", h);
  return String(buf);
}

// Carrega hash da NVS
void authCarregar() {
  Preferences p;
  p.begin("auth", true);
  authSenhaHash = p.getString("hash", "");
  p.end();
}

// Guarda hash na NVS
void authSalvar(const String& hash) {
  //REINICIAR SISTEMA DE SENHA
  // Preferences p;
  // p.begin("auth", false);
  // p.putString("hash", hash);
  // p.end();
  authSenhaHash = hash;
}

bool authTemSenha()  { return authSenhaHash.length() > 0; }
bool authVerificar(const String& senha) { return authHash(senha) == authSenhaHash; }

// Gera token aleatório de 32 chars hex
String authGerarToken() {
  String t = "";
  for (int i = 0; i < 32; i++) t += String(random(0, 16), HEX);
  return t;
}

bool authSessaoValida(const String& token) {
  return token.length() == 32 && token == authSessaoToken;
}

// Lê cookie da request HTTP
String authGetCookie(const String& nome) {
  if (!server.hasHeader("Cookie")) return "";
  String cookies = server.header("Cookie");
  String chave = nome + "=";
  int pos = cookies.indexOf(chave); 
  if (pos == -1) return "";
  pos += chave.length();
  int fim = cookies.indexOf(';', pos);
  if (fim == -1) fim = cookies.length();
  return cookies.substring(pos, fim);
}

// Verifica se o pedido actual tem sessão válida
bool authPedidoAutorizado() {
  return authSessaoValida(authGetCookie("irl_session"));
}



// ─── PROTÓTIPOS ──────────────────────────────────────────────
void lerSensores();
void maquinaEstados();
void controlarReles(bool seg, bool bomba);
void controlarLEDs();
void adicionarLog(const String& msg);
int  calcularMetaSolo();
bool chuvaValida();
bool soloSaturado();
bool horarioValido();
bool diaValido();
bool timeout_rega();
bool podeLigarBomba();
void sincronizarNTP();
void carregarConfig();
void salvarConfig();
void iniciarWebServer();
String estadoJSON();
String paginaHTML();
String obterLogs();


// =========
//  SETUP
// =========
void setup() {
  Serial.begin(115200);
  Serial.println("\n=== IRRIGAÇÃO IoT — BOOT ===");

  // Pinos de saída
pinMode(PIN_PWR_SOLO_A,   OUTPUT);
pinMode(PIN_PWR_SOLO_B,   OUTPUT);
pinMode(PIN_RELE_SEG,     OUTPUT);
pinMode(PIN_RELE_BOMBA,   OUTPUT);
pinMode(PIN_LED_VERDE,    OUTPUT);
pinMode(PIN_LED_AZUL,     OUTPUT);
pinMode(PIN_LED_VERMELHO, OUTPUT);
pinMode(PIN_LED_AMARELO,  OUTPUT);

  // Pinos de entrada
pinMode(PIN_CHUVA_DIG, INPUT);
// pinMode(PIN_NIVEL,     INPUT);

  // BOOT SEGURO — tudo desligado
controlarReles(false, false);
digitalWrite(PIN_PWR_SOLO_A, LOW);
digitalWrite(PIN_PWR_SOLO_B, LOW);
digitalWrite(PIN_LED_VERMELHO, LED_ON);

  // I2C e DS3231
Wire.begin(21, 22);
if (!rtc.begin()) {
Serial.println("[ERRO] DS3231 não encontrado!");
} else {
    if (rtc.lostPower()) {
      rtc.adjust(DateTime(2025, 1, 1, 0, 0, 0));
      Serial.println("[AVISO] RTC sem energia — hora resetada.");
    }
  }

  // DHT11
dht.begin();

  // NVS
  carregarConfig();
  authCarregar(); // Carrega senha de autenticação
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print("[WiFi] Conectando");
  unsigned long t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 10000) {
    delay(300); Serial.print(".");
  }
  Serial.println();

  if (WiFi.status() == WL_CONNECTED) {
    sincronizarNTP();
    
    // Aguarda o IP estar disponível
    int tentativas = 0;
    while (WiFi.localIP() == IPAddress(0,0,0,0) && tentativas < 20) {
        delay(200);
        tentativas++;
    }
    
    String ip = WiFi.localIP().toString();
    adicionarLog("WiFi conectado!");
    adicionarLog("IP: " + ip);
    
    // Imprime também no Monitor Serie bem visivel
  Serial.println("================================");
  Serial.println("  IP DO DASHBOARD: " + ip);
  Serial.println("  Acede em: http://" + ip);
  Serial.println("================================");
} else {
    adicionarLog("WiFi: offline — usando RTC local");
}

  // Watchdog timer
  const esp_task_wdt_config_t wdt_config = {
  .timeout_ms    = WDT_TIMEOUT_S * 1000,
  .idle_core_mask = (1 << portNUM_PROCESSORS) - 1,
  .trigger_panic  = true
};
esp_task_wdt_init(&wdt_config);
esp_task_wdt_add(NULL);

  // Web server
iniciarWebServer();

  // Leitura inicial
lerSensores();

adicionarLog("Sistema iniciado com sucesso");
digitalWrite(PIN_LED_VERMELHO, LED_OFF);
estadoAtual = IDLE;

}
// ===========
//  LOOP
// ===========
void loop() {
  esp_task_wdt_reset();
  server.handleClient();

  // Leituras a cada 2 segundos (não bloqueante)
  if (millis() - t_ultima_leitura >= 2000) {
    t_ultima_leitura = millis();
    lerSensores();
  }

  maquinaEstados();
  controlarLEDs();

  // Sincronização NTP quando Wi-Fi disponível
  if (WiFi.status() == WL_CONNECTED) {
    timeClient.update();
  }
}


// ==================
//  MÓDULO: SENSORES
// ==================
void lerSensores() {

  // ── DHT11
  float t = dht.readTemperature();
  float h = dht.readHumidity();
  if (!isnan(t) && !isnan(h) && t > -10 && t < 80) {
    sens.temperatura = t;
    sens.humidade_ar = h;
    sens.dht_ok = true;
  } else {
    sens.dht_ok = false;
    adicionarLog("ERRO: Falha leitura DHT11");
  }

  // ── Solo — alimenta, lê, desliga (reduz electrólise)
  digitalWrite(PIN_PWR_SOLO_A, HIGH);
  digitalWrite(PIN_PWR_SOLO_B, HIGH);
  delayMicroseconds(10000); // 10ms — estabilização mínima

  int rawA = analogRead(PIN_SOLO_A);
  int rawB = analogRead(PIN_SOLO_B);

  digitalWrite(PIN_PWR_SOLO_A, LOW);
  digitalWrite(PIN_PWR_SOLO_B, LOW);

  sens.solo_a = constrain(map(rawA, 4095, 0, 0, 100), 0, 100);
  sens.solo_b = constrain(map(rawB, 4095, 0, 0, 100), 0, 100);
  sens.solo_media = (sens.solo_a + sens.solo_b) / 2;
  sens.solo_ok = (sens.solo_media >= 5 && sens.solo_media <= 95);
  if (!sens.solo_ok) adicionarLog("ERRO: Leitura solo suspeita (" + String(sens.solo_media) + "%)");

  // ── Chuva
  sens.chuva_ana = map(analogRead(PIN_CHUVA_ANA),4095, 0, 0, 4095);
  sens.chuva_dig = !(digitalRead(PIN_CHUVA_DIG));
  sens.chuva_valida = chuvaValida();

  // ── Nível reservatório (HIGH = tem água)
  sens.nivel_ok = digitalRead(PIN_NIVEL);
}


// ================================================================
//  MÓDULO: SEGURANÇA E CONDIÇÕES
// ================================================================

// Filtro temporal — chuva só é válida após X segundos contínuos
bool chuvaValida() {
  bool detectada = sens.chuva_dig || (sens.chuva_ana > cfg.chuva_threshold);
  if (detectada) {
    if (t_chuva_detectada == 0) t_chuva_detectada = millis();
    return (millis() - t_chuva_detectada >= (unsigned long)cfg.chuva_tempo_s * 1000);
  } else {
    t_chuva_detectada = 0;
    return false;
  }
}

// Lógica adaptativa: meta de humidade varia com temperatura e humidade do ar
int calcularMetaSolo() {
  int meta;
  if      (sens.temperatura < 20) meta = 30;
  else if (sens.temperatura <= 28) meta = 40;
  else                             meta = 50;

  if (sens.humidade_ar < 40) meta += 5;  // Ar seco → solo precisa de mais
  if (sens.humidade_ar > 70) meta -= 5;  // Ar húmido → solo precisa de menos

  return constrain(meta, 20, 70);
}

// Histerese: solo saturado se acima da meta + margem
bool soloSaturado() {
  return sens.solo_media >= cfg.solo_max;
}

bool horarioValido() {
  DateTime now = rtc.now();
  int hr = now.hour();
  return (hr >= cfg.rega_hora_ini && hr <= cfg.rega_hora_fim);
}

bool diaValido() {
  DateTime now = rtc.now();
  return cfg.dias[now.dayOfTheWeek()]; // 0=Dom
}

bool timeout_rega() {
  if (!irrigacao_ativa) return false;
  return (millis() - t_irrigacao_inicio >= (unsigned long)cfg.rega_duracao_max * 1000);
}

bool podeLigarBomba() {
  return sens.dht_ok
      && sens.solo_ok
      && sens.nivel_ok
      && !sens.chuva_valida
      && !soloSaturado();
}


// ================================================================
//  MÓDULO: RELÉS (INTERTRAVAMENTO FÍSICO)
// ================================================================
// Arquitectura:  Fonte → Relé Seg → Relé Bomba → Bomba
// Relé Seg desligado = bomba SEM alimentação física (fail-safe)
void controlarReles(bool seg, bool bomba) {
  if (!seg) bomba = false; // intertravamento lógico
  digitalWrite(PIN_RELE_SEG,   seg   ? RELAY_ON : RELAY_OFF);
  digitalWrite(PIN_RELE_BOMBA, bomba ? RELAY_ON : RELAY_OFF);
  irrigacao_ativa = (seg && bomba);
}


// ================================================================
//  MÓDULO: MÁQUINA DE ESTADOS
// ================================================================
void maquinaEstados() {
  // ── MANUTENÇÃO TEM PRIORIDADE TOTAL ─────────────────
  // Corre ANTES de qualquer verificação de sensor
  if (modo_manutencao) {
    // Garante que entra no estado correcto
    if (estadoAtual != MODO_MANUTENCAO) {
      t_manutencao_ini = millis();
      estadoAtual = MODO_MANUTENCAO;
    }
    // Timeout de 5 minutos
    if (millis() - t_manutencao_ini >= MANUTENCAO_MAX_MS) {
      modo_manutencao = false;
      bomba_manual    = false;
      controlarReles(false, false);
      adicionarLog("→ IDLE (manutenção encerrada por timeout)");
      estadoAtual = IDLE;
      return;
    }
    // Liga ou desliga bomba — SEM verificar sensor nenhum
    if (bomba_manual) {
      controlarReles(true, true);
    } else {
      controlarReles(false, false);
    }
    return; // Sai sem executar mais nada abaixo
  }
  // ── A PARTIR DAQUI: MODO NORMAL ─────────────────────
  // Prioridades absolutas
  if (estadoAtual != BOOT && estadoAtual != ERRO_SENSOR) {
    if (!sens.dht_ok || !sens.solo_ok) {
      controlarReles(false, false);
      if (estadoAtual != ERRO_SENSOR) {
        adicionarLog("→ ERRO_SENSOR");
        estadoAtual = ERRO_SENSOR;
      }
      return;
    }
  }
  // Verificações durante irrigação activa
  if (estadoAtual == IRRIGANDO || estadoAtual == MODO_MANUAL) {
    if (timeout_rega()) {
      controlarReles(false, false);
      adicionarLog("→ TIMEOUT SEGURANÇA");
      estadoAtual = TIMEOUT_SEGURANCA;
      return;
    }
    if (!sens.nivel_ok) {
      controlarReles(false, false);
      adicionarLog("→ RESERVATÓRIO VAZIO");
      estadoAtual = RESERVATORIO_VAZIO;
      return;
    }
    if (sens.chuva_valida) {
      controlarReles(false, false);
      adicionarLog("→ PAUSADO (chuva)");
      estadoAtual = PAUSADO_CHUVA;
      return;
    }
    if (soloSaturado()) {
      controlarReles(false, false);
      adicionarLog("→ SOLO IDEAL");
      estadoAtual = SOLO_IDEAL;
      return;
    }
  }
  switch (estadoAtual) {
    case IDLE:
      controlarReles(false, false);
      if (bomba_manual) {
        if (podeLigarBomba()) {
          t_irrigacao_inicio = millis();
          controlarReles(true, true);
          estadoAtual = MODO_MANUAL;
          adicionarLog("→ MODO MANUAL iniciado");
        } else {
          bomba_manual = false;
          adicionarLog("Manual BLOQUEADO — verifica sensores");
        }
      } else if (diaValido() && horarioValido()) {
        estadoAtual = VERIFICANDO_CONDICOES;
      } else {
        estadoAtual = AGUARDANDO_HORARIO;
      }
      break;
    case AGUARDANDO_HORARIO:
      if (bomba_manual) { estadoAtual = IDLE; break; }
      if (diaValido() && horarioValido()) estadoAtual = VERIFICANDO_CONDICOES;
      break;
    case VERIFICANDO_CONDICOES:
      if (!podeLigarBomba()) {
         if(sens.chuva_valida) estadoAtual = PAUSADO_CHUVA;
        else if (soloSaturado())  estadoAtual = SOLO_IDEAL;
        else if (!sens.nivel_ok) estadoAtual = RESERVATORIO_VAZIO;
       else if (!sens.dht_ok || !sens.solo_ok) estadoAtual = ERRO_SENSOR; // ← NOVO
       else  estadoAtual = AGUARDANDO_HORARIO;
} 
    else if (sens.solo_media < cfg.solo_min) {
        t_irrigacao_inicio = millis();
        controlarReles(true, true);
        adicionarLog("→ IRRIGANDO (solo=" + String(sens.solo_media) + "%)");
        estadoAtual = IRRIGANDO;
      } else {
        estadoAtual = SOLO_IDEAL;
      }
      break;
    case IRRIGANDO:
      break;
    case PAUSADO_CHUVA:
      if (!sens.chuva_valida) {
        adicionarLog("→ IDLE (chuva cessou)");
        estadoAtual = IDLE;
      }
      break;
    case SOLO_IDEAL:
      if (sens.solo_media < cfg.solo_min) estadoAtual = VERIFICANDO_CONDICOES;
      else if (!horarioValido() || !diaValido()) estadoAtual = AGUARDANDO_HORARIO;
      break;
    case MODO_MANUAL:
      if (!bomba_manual) {
        controlarReles(false, false);
        adicionarLog("→ IDLE (manual desligado)");
        estadoAtual = IDLE;
      }
      break;
    case RESERVATORIO_VAZIO:
      controlarReles(false, false);
      if (sens.nivel_ok) {
        adicionarLog("→ IDLE (reservatório reposto)");
        estadoAtual = IDLE;
      }
      break;
    case ERRO_SENSOR:
      controlarReles(false, false);
      if (sens.dht_ok && sens.solo_ok) {
        adicionarLog("→ IDLE (sensores recuperados)");
        estadoAtual = IDLE;
      }
      break;
    case TIMEOUT_SEGURANCA:
      controlarReles(false, false);
      break;
    default:
      estadoAtual = IDLE;
      break;
  }
}


// ================================================================
//  MÓDULO: LEDs DE ESTADO
// ================================================================
void controlarLEDs() {
  digitalWrite(PIN_LED_VERDE,    LED_OFF);
  digitalWrite(PIN_LED_AZUL,     LED_OFF);
  digitalWrite(PIN_LED_VERMELHO, LED_OFF);
  digitalWrite(PIN_LED_AMARELO,  LED_OFF);

  switch (estadoAtual) {
    case IRRIGANDO:
      digitalWrite(PIN_LED_AZUL, LED_ON);
      break;
    case MODO_MANUAL:
      digitalWrite(PIN_LED_AZUL,    LED_ON);
      digitalWrite(PIN_LED_AMARELO, LED_ON);
      break;
    case MODO_MANUTENCAO:
      digitalWrite(PIN_LED_AMARELO, LED_ON);
      break;
    case PAUSADO_CHUVA:
      digitalWrite(PIN_LED_AMARELO, LED_ON);
      break;
    case ERRO_SENSOR:
    case TIMEOUT_SEGURANCA:
    case RESERVATORIO_VAZIO:
      // Pisca vermelho a 1Hz
      if ((millis() / 500) % 2 == 0) digitalWrite(PIN_LED_VERMELHO, LED_ON);
      break;
    default:
      digitalWrite(PIN_LED_VERDE, LED_ON);
      break;
  }
}


// ================================================================
//  MÓDULO: LOG
// ================================================================
void adicionarLog(const String& msg) {
  DateTime now = rtc.now();
  char ts[18];
  snprintf(ts, sizeof(ts), "%02d/%02d %02d:%02d:%02d",
           now.day(), now.month(), now.hour(), now.minute(), now.second());
  logBuffer[logIdx % LOG_MAX] = String(ts) + "  " + msg;
  logIdx++;
  Serial.println("[LOG] " + msg);
}

String obterLogs() {
  String out = "[";
  int total = min(logIdx, LOG_MAX);
  for (int i = 0; i < total; i++) {
    int idx = (logIdx - total + i) % LOG_MAX;
    String s = logBuffer[idx];
    s.replace("\"", "'");
    out += "\"" + s + "\"";
    if (i < total - 1) out += ",";
  }
  return out + "]";
}


// ================================================================
//  MÓDULO: NTP + RTC
// ================================================================
void sincronizarNTP() {
  timeClient.begin();
  for (int i = 0; i < 5; i++) {
    if (timeClient.update()) break;
    delay(500);
  }
  unsigned long epoch = timeClient.getEpochTime();
  if (epoch > 1700000000UL) {
    rtc.adjust(DateTime((uint32_t)epoch));
    adicionarLog("NTP sincronizado com sucesso");
  }
}


// ================================================================
//  MÓDULO: NVS / PREFERENCES
// ================================================================
void carregarConfig() {
  prefs.begin("irrig", true);
  cfg.solo_min         = prefs.getInt("solo_min",  30);
  cfg.solo_max         = prefs.getInt("solo_max",  42);
  cfg.chuva_threshold  = prefs.getInt("chuva_thr", 1500);
  cfg.chuva_tempo_s    = prefs.getInt("chuva_t",   10);
  cfg.rega_hora_ini    = prefs.getInt("hr_ini",    18);
  cfg.rega_hora_fim    = prefs.getInt("hr_fim",    22);
  cfg.rega_duracao_max = prefs.getInt("duracao",   600);
  for (int i = 0; i < 7; i++)
    cfg.dias[i] = prefs.getBool(("d" + String(i)).c_str(), (i == 0 || i == 5 || i == 6));
  prefs.end();
  Serial.println("[NVS] Configurações carregadas");
}

void salvarConfig() {
  prefs.begin("irrig", false);
  prefs.putInt("solo_min",  cfg.solo_min);
  prefs.putInt("solo_max",  cfg.solo_max);
  prefs.putInt("chuva_thr", cfg.chuva_threshold);
  prefs.putInt("chuva_t",   cfg.chuva_tempo_s);
  prefs.putInt("hr_ini",    cfg.rega_hora_ini);
  prefs.putInt("hr_fim",    cfg.rega_hora_fim);
  prefs.putInt("duracao",   cfg.rega_duracao_max);
  for (int i = 0; i < 7; i++)
    prefs.putBool(("d" + String(i)).c_str(), cfg.dias[i]);
  prefs.end();
  adicionarLog("Configurações salvas em NVS");
}


// ================================================================
//  MÓDULO: JSON DE ESTADO
// ================================================================
String estadoJSON() {
  DateTime now = rtc.now();
  char dtBuf[11], hrBuf[9];
  snprintf(dtBuf, sizeof(dtBuf), "%02d/%02d/%04d", now.day(), now.month(), now.year());
  snprintf(hrBuf, sizeof(hrBuf), "%02d:%02d:%02d", now.hour(), now.minute(), now.second());

  const char* diasSem[] = {"Dom","Seg","Ter","Qua","Qui","Sex","Sáb"};
  int dow = now.dayOfTheWeek();

  unsigned long decorrido = irrigacao_ativa ? (millis() - t_irrigacao_inicio) / 1000 : 0;

  String j = "{";
  j += "\"estado\":\""      + String(nomeEstado[estadoAtual]) + "\",";
  j += "\"temperatura\":"   + String(sens.temperatura, 1)     + ",";
  j += "\"humidade_ar\":"   + String(sens.humidade_ar, 1)     + ",";
  j += "\"solo_a\":"        + String(sens.solo_a)             + ",";
  j += "\"solo_b\":"        + String(sens.solo_b)             + ",";
  j += "\"solo_media\":"    + String(sens.solo_media)         + ",";
  j += "\"solo_min\":"      + String(cfg.solo_min)            + ",";
  j += "\"solo_max\":"      + String(cfg.solo_max)            + ",";
  j += "\"meta_solo\":"     + String(calcularMetaSolo())      + ",";
  j += "\"chuva_ana\":"     + String(sens.chuva_ana)          + ",";
  j += "\"chuva_dig\":"     + String(sens.chuva_dig  ? "true":"false") + ",";
  j += "\"chuva_valida\":"  + String(sens.chuva_valida?"true":"false") + ",";
  j += "\"nivel_ok\":"      + String(sens.nivel_ok   ? "true":"false") + ",";
  j += "\"irrigando\":"     + String(irrigacao_ativa  ? "true":"false") + ",";
  j += "\"rele_seg\":"      + String(digitalRead(PIN_RELE_SEG)   == RELAY_ON ? "true":"false") + ",";
  j += "\"rele_bomba\":"    + String(digitalRead(PIN_RELE_BOMBA) == RELAY_ON ? "true":"false") + ",";
  j += "\"decorrido\":"     + String(decorrido)               + ",";
  j += "\"duracao_max\":"   + String(cfg.rega_duracao_max)    + ",";
  j += "\"hora_ini\":"      + String(cfg.rega_hora_ini)       + ",";
  j += "\"hora_fim\":"      + String(cfg.rega_hora_fim)       + ",";
  j += "\"data\":\""        + String(dtBuf)                   + "\",";
  j += "\"hora\":\""        + String(hrBuf)                   + "\",";
  j += "\"dia_semana\":\""  + String(diasSem[dow])            + "\",";
  j += "\"logs\":"          + obterLogs();
  j += "}";
  return j;
}




// ── Página de login / primeiro acesso
String paginaLogin(bool primeiroAcesso, bool erroSenha) {
  String html = R"rawliteral(
<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Irrigação IoT — Acesso</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;600;800&display=swap');
:root{--bg:#080c10;--card:#121820;--border:#1e2830;--accent:#00e5a0;--danger:#ff3c5a;--text:#dce8f0;--muted:#4a6070;--r:14px;}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--text);font-family:'Syne',sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.box{background:var(--card);border:1px solid var(--border);border-radius:20px;padding:36px 28px;width:100%;max-width:360px}
.icon{text-align:center;font-size:2.8rem;margin-bottom:16px}
h1{text-align:center;font-size:1.3rem;font-weight:800;color:var(--accent);margin-bottom:6px}
.sub{text-align:center;font-size:.78rem;color:var(--muted);margin-bottom:28px;font-family:'JetBrains Mono',monospace}
label{display:block;font-size:.6rem;font-family:'JetBrains Mono',monospace;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:6px}
input{width:100%;background:var(--bg);border:1px solid var(--border);border-radius:10px;color:var(--text);padding:12px 14px;font-family:'JetBrains Mono',monospace;font-size:.88rem;outline:none;transition:border-color .2s;margin-bottom:16px}
input:focus{border-color:var(--accent)}
.btn{width:100%;padding:14px;background:var(--accent);color:#000;border:none;border-radius:10px;font-family:'Syne',sans-serif;font-weight:800;font-size:.9rem;cursor:pointer;transition:all .2s;margin-top:4px}
.btn:hover{background:#00c888;transform:translateY(-1px)}
.erro{background:#ff3c5a15;border:1px solid var(--danger);border-radius:10px;padding:10px 14px;font-size:.78rem;color:var(--danger);margin-bottom:16px;text-align:center;font-family:'JetBrains Mono',monospace}
</style>
</head>
<body>
<div class="box">
  <div class="icon">💧</div>
)rawliteral";

  if (primeiroAcesso) {
    html += R"rawliteral(
  <h1>CRIAR SENHA</h1>
  <div class="sub">Primeiro acesso — define a tua senha</div>
  )rawliteral";
    if (erroSenha) html += R"rawliteral(<div class="erro">⚠ As senhas não coincidem</div>)rawliteral";
    html += R"rawliteral(
  <form method="POST" action="/auth/setup">
    <label>Nova Senha</label>
    <input type="password" name="senha" placeholder="••••••••" required minlength="4">
    <label>Confirmar Senha</label>
    <input type="password" name="confirmar" placeholder="••••••••" required minlength="4">
    <button class="btn" type="submit">✓ Criar Senha</button>
  </form>
)rawliteral";
  } else {
    html += R"rawliteral(
  <h1>IRRIGAÇÃO IoT</h1>
  <div class="sub">Insere a senha para aceder</div>
  )rawliteral";
    if (erroSenha) html += R"rawliteral(<div class="erro">⚠ Senha incorrecta. Tenta novamente.</div>)rawliteral";
    html += R"rawliteral(
  <form method="POST" action="/auth/login">
    <label>Senha</label>
    <input type="password" name="senha" placeholder="••••••••" required autofocus>
    <button class="btn" type="submit">→ Entrar</button>
  </form>
)rawliteral";
  }

  html += R"rawliteral(
</div>
</body>
</html>
)rawliteral";
  return html;
}

// ── Modal de mudar senha (injectado no dashboard)
String htmlModalSenha() {
  return R"rawliteral(
<!-- MODAL MUDAR SENHA -->
<div id="modalSenha" style="display:none;position:fixed;inset:0;background:#000000cc;z-index:1000;display:none;align-items:center;justify-content:center;padding:20px">
  <div style="background:#121820;border:1px solid #1e2830;border-radius:16px;padding:28px;width:100%;max-width:340px">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:20px">
      <span style="font-weight:800;font-size:1rem;color:#00e5a0">🔑 Mudar Senha</span>
      <button onclick="fecharModal()" style="background:none;border:none;color:#4a6070;font-size:1.2rem;cursor:pointer">✕</button>
    </div>
    <div id="msgModal" style="display:none;padding:10px 14px;border-radius:8px;font-size:.75rem;font-family:'JetBrains Mono',monospace;margin-bottom:14px;text-align:center"></div>
    <div>
      <label style="display:block;font-size:.6rem;font-family:'JetBrains Mono',monospace;color:#4a6070;text-transform:uppercase;letter-spacing:1px;margin-bottom:5px">Senha Actual</label>
      <input type="password" id="senhaAtual" placeholder="••••••••" style="width:100%;background:#080c10;border:1px solid #1e2830;border-radius:8px;color:#dce8f0;padding:10px 12px;font-family:'JetBrains Mono',monospace;font-size:.82rem;outline:none;margin-bottom:12px">
      <label style="display:block;font-size:.6rem;font-family:'JetBrains Mono',monospace;color:#4a6070;text-transform:uppercase;letter-spacing:1px;margin-bottom:5px">Nova Senha</label>
      <input type="password" id="senhaNova" placeholder="••••••••" style="width:100%;background:#080c10;border:1px solid #1e2830;border-radius:8px;color:#dce8f0;padding:10px 12px;font-family:'JetBrains Mono',monospace;font-size:.82rem;outline:none;margin-bottom:12px">
      <label style="display:block;font-size:.6rem;font-family:'JetBrains Mono',monospace;color:#4a6070;text-transform:uppercase;letter-spacing:1px;margin-bottom:5px">Confirmar Nova Senha</label>
      <input type="password" id="senhaConfirmar" placeholder="••••••••" style="width:100%;background:#080c10;border:1px solid #1e2830;border-radius:8px;color:#dce8f0;padding:10px 12px;font-family:'JetBrains Mono',monospace;font-size:.82rem;outline:none;margin-bottom:18px">
      <button onclick="submeterMudanca()" style="width:100%;padding:12px;background:#00e5a0;color:#000;border:none;border-radius:10px;font-family:'Syne',sans-serif;font-weight:800;font-size:.88rem;cursor:pointer">Confirmar</button>
      <button onclick="submeterLogout()" style="width:100%;padding:10px;background:none;border:1px solid #ff3c5a22;color:#ff3c5a;border-radius:10px;font-family:'Syne',sans-serif;font-size:.82rem;cursor:pointer;margin-top:8px">Terminar Sessão</button>
    </div>
  </div>
</div>
<script>
function abrirModal(){document.getElementById('modalSenha').style.display='flex';}
function fecharModal(){document.getElementById('modalSenha').style.display='none';document.getElementById('msgModal').style.display='none';}
function mostrarMsgModal(txt,ok){
  var el=document.getElementById('msgModal');
  el.textContent=txt;
  el.style.display='block';
  el.style.background=ok?'#00e5a015':'#ff3c5a15';
  el.style.border='1px solid '+(ok?'#00e5a0':'#ff3c5a');
  el.style.color=ok?'#00e5a0':'#ff3c5a';
}
function submeterMudanca(){
  var params=new URLSearchParams({
    atual:document.getElementById('senhaAtual').value,
    nova:document.getElementById('senhaNova').value,
    confirmar:document.getElementById('senhaConfirmar').value
  });
  fetch('/auth/change?'+params.toString())
    .then(r=>r.text())
    .then(t=>{
      if(t==='ok'){mostrarMsgModal('✓ Senha alterada com sucesso!',true);setTimeout(fecharModal,2000);}
      else if(t==='erroAtual'){mostrarMsgModal('✗ Senha actual incorrecta',false);}
      else if(t==='erroMatch'){mostrarMsgModal('✗ As senhas não coincidem',false);}
      else if(t==='erroCurta'){mostrarMsgModal('✗ Senha demasiado curta (mín. 4)',false);}
      else{mostrarMsgModal('✗ Erro desconhecido',false);}
    });
}
function submeterLogout(){
  fetch('/auth/logout').then(()=>window.location.href='/');
}
</script>
)rawliteral";
}

// ================================================================
//  MÓDULO: PÁGINA HTML (Dashboard Web)
// ================================================================
String paginaHTML() {
  return R"rawliteral(
<!DOCTYPE html>
<html lang="pt">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Irrigação IoT</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Syne:wght@400;600;800&display=swap');

:root {
  --bg:       #080c10;
  --surface:  #0e1318;
  --card:     #121820;
  --border:   #1e2830;
  --accent:   #00e5a0;
  --blue:     #00aaff;
  --warn:     #ffaa00;
  --danger:   #ff3c5a;
  --text:     #dce8f0;
  --muted:    #4a6070;
  --mono:     'JetBrains Mono', monospace;
  --sans:     'Syne', sans-serif;
  --r:        12px;
}
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
html { scroll-behavior: smooth; }
body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  min-height: 100vh;
  padding: 16px;
  max-width: 700px;
  margin: 0 auto;
}

/* Header */
.header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 20px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--border);
}
.logo { font-size: 1.1rem; font-weight: 800; color: var(--accent); letter-spacing: -0.5px; }
.logo span { color: var(--muted); font-weight: 400; font-size: .8rem; margin-left: 6px; }
.conn-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 8px var(--accent); }

/* Clock */
.clock-row {
  display: flex;
  align-items: baseline;
  gap: 12px;
  margin-bottom: 18px;
}
.clock-time {
  font-family: var(--mono);
  font-size: 2.4rem;
  font-weight: 700;
  color: var(--text);
  letter-spacing: 2px;
}
.clock-meta { font-size: .78rem; color: var(--muted); }

/* Estado badge */
.estado-row { margin-bottom: 20px; }
.badge {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 7px 14px;
  border-radius: 20px;
  font-family: var(--mono);
  font-size: .72rem;
  font-weight: 700;
  letter-spacing: .5px;
  border: 1px solid currentColor;
  transition: all .3s;
}
.badge.verde   { color: var(--accent);  background: #00e5a010; }
.badge.azul    { color: var(--blue);    background: #00aaff10; }
.badge.amarelo { color: var(--warn);    background: #ffaa0010; }
.badge.vermelho{ color: var(--danger);  background: #ff3c5a10; }
.badge-dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor;
             animation: pulse 1.4s infinite; }
@keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.3} }

/* Secções */
.section-title {
  font-size: .65rem;
  font-family: var(--mono);
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 2px;
  margin: 22px 0 10px;
}

/* Grid de sensores */
.sensor-grid {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 8px;
}
@media(max-width:420px){ .sensor-grid{ grid-template-columns: repeat(2,1fr); } }

.sensor-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 13px;
  position: relative;
  overflow: hidden;
  transition: border-color .3s;
}
.sensor-card:hover { border-color: #2e3d4a; }
.sensor-card::after {
  content: '';
  position: absolute;
  top: 0; left: 0; right: 0;
  height: 2px;
  background: linear-gradient(90deg, transparent, var(--accent-line, #00e5a030), transparent);
}
.s-icon { font-size: 1rem; margin-bottom: 6px; opacity: .7; }
.s-label { font-size: .6rem; font-family: var(--mono); color: var(--muted); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 4px; }
.s-value { font-size: 1.35rem; font-weight: 800; color: var(--text); }
.s-unit  { font-size: .72rem; color: var(--muted); margin-left: 1px; }
.s-status { font-size: .78rem; font-weight: 600; }
.s-status.ok    { color: var(--accent); }
.s-status.alerta{ color: var(--warn); }
.s-status.erro  { color: var(--danger); }

/* Barra de solo */
.solo-bar-wrap { margin-top: 8px; }
.solo-bar-bg {
  height: 4px;
  background: var(--border);
  border-radius: 2px;
  overflow: visible;
  position: relative;
  margin-top: 6px;
}
.solo-bar-fill {
  height: 100%;
  border-radius: 2px;
  background: linear-gradient(90deg, var(--blue), var(--accent));
  transition: width .6s cubic-bezier(.4,0,.2,1);
  position: relative;
}
.solo-bar-min, .solo-bar-max {
  position: absolute;
  top: -10px;
  width: 1px;
  height: 24px;
  background: #ffffff20;
}
.solo-bar-min::after, .solo-bar-max::after {
  content: attr(data-v) '%';
  position: absolute;
  top: 14px;
  left: -8px;
  font-size: .55rem;
  font-family: var(--mono);
  color: var(--muted);
  white-space: nowrap;
}

/* Progresso irrigação */
.prog-wrap { margin-top: 8px; }
.prog-bar-bg { height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; margin-top: 4px; }
.prog-bar-fill { height: 100%; background: var(--blue); border-radius: 2px; transition: width .5s; }
.prog-text { font-size: .6rem; font-family: var(--mono); color: var(--muted); margin-top: 2px; display: flex; justify-content: space-between; }

/* Relés */
.rele-row {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
}
.rele-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 12px 14px;
  display: flex;
  align-items: center;
  gap: 10px;
}
.rele-indicator {
  width: 10px; height: 10px; border-radius: 50%; flex-shrink: 0; transition: all .3s;
}
.rele-indicator.on  { background: var(--accent); box-shadow: 0 0 10px var(--accent); }
.rele-indicator.off { background: #1e2830; }
.rele-label { font-size: .68rem; font-family: var(--mono); color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }
.rele-estado { font-size: .78rem; font-weight: 600; color: var(--text); }

/* Controlo */
.btn-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
.btn {
  padding: 13px;
  border: 1px solid var(--border);
  border-radius: var(--r);
  background: var(--card);
  color: var(--text);
  font-family: var(--sans);
  font-size: .8rem;
  font-weight: 600;
  cursor: pointer;
  transition: all .2s;
  letter-spacing: .2px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
}
.btn:hover { transform: translateY(-1px); }
.btn:active{ transform: translateY(0); opacity: .8; }
.btn-ligar  { border-color: var(--blue);   color: var(--blue);   background: #00aaff0c; }
.btn-ligar:hover  { background: #00aaff18; }
.btn-parar  { border-color: var(--danger); color: var(--danger); background: #ff3c5a0c; }
.btn-parar:hover  { background: #ff3c5a18; }
.btn-manu   { border-color: var(--warn);   color: var(--warn);   background: #ffaa000c; }
.btn-manu:hover   { background: #ffaa0018; }
.btn-reset  { border-color: var(--muted);  color: var(--muted); }
.btn-reset:hover  { background: #1e2830; color: var(--text); }

/* Config */
.config-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 16px;
}
.cfg-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 14px; }
.cfg-item label {
  display: block;
  font-size: .6rem;
  font-family: var(--mono);
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 1px;
  margin-bottom: 5px;
}
.cfg-item input {
  width: 100%;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  color: var(--text);
  padding: 8px 10px;
  font-family: var(--mono);
  font-size: .82rem;
  outline: none;
  transition: border-color .2s;
}
.cfg-item input:focus { border-color: var(--accent); }
.dias-label {
  font-size: .6rem;
  font-family: var(--mono);
  color: var(--muted);
  text-transform: uppercase;
  letter-spacing: 1px;
  margin-bottom: 8px;
}
.dias-row { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 14px; }
.dia-btn {
  width: 36px; height: 36px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--bg);
  color: var(--muted);
  font-family: var(--mono);
  font-size: .7rem;
  cursor: pointer;
  transition: all .2s;
  font-weight: 600;
}
.dia-btn.on { background: var(--accent); color: #000; border-color: var(--accent); }
.dia-btn:hover:not(.on) { border-color: #2e3d4a; color: var(--text); }
.btn-salvar {
  width: 100%;
  padding: 13px;
  background: var(--accent);
  color: #000;
  border: none;
  border-radius: var(--r);
  font-family: var(--sans);
  font-weight: 800;
  font-size: .85rem;
  cursor: pointer;
  transition: all .2s;
  letter-spacing: .5px;
}
.btn-salvar:hover { background: #00c888; transform: translateY(-1px); }

/* Log */
.log-card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--r);
  padding: 14px;
  max-height: 200px;
  overflow-y: auto;
}
.log-entry {
  font-family: var(--mono);
  font-size: .68rem;
  color: #4a6070;
  padding: 3px 0;
  border-bottom: 1px solid #ffffff05;
  line-height: 1.5;
}
.log-entry:last-child { border-bottom: none; }
.log-entry .log-ts { color: #2a3a48; margin-right: 8px; }

::-webkit-scrollbar { width: 3px; }
::-webkit-scrollbar-track { background: var(--surface); }
::-webkit-scrollbar-thumb { background: var(--border); border-radius: 2px; }
</style>
</head>
<body>

<!-- HEADER -->
<div class="header">
  <div class="logo">💧 IRRIGAÇÃO IoT <span>Ricardo & Lourenco</span></div>
  <button onclick="abrirModal()" style="background:none;border:1px solid #1e2830;border-radius:8px;padding:6px 10px;color:#4a6070;font-size:.7rem;cursor:pointer;font-family:Syne,sans-serif;margin-right:8px">🔑</button><div class="conn-dot" id="connDot"></div>
</div>

<!-- RELÓGIO -->
<div class="clock-row">
  <div class="clock-time" id="hora">--:--:--</div>
  <div class="clock-meta" id="dataDia">--- · ---</div>
</div>

<!-- ESTADO -->
<div class="estado-row">
  <span class="badge verde" id="badge">
    <span class="badge-dot"></span>
    <span id="badgeTxt">CARREGANDO...</span>
  </span>
</div>

<!-- SENSORES -->
<div class="section-title">Sensores Ambientais</div>
<div class="sensor-grid">

  <div class="sensor-card">
    <div class="s-icon">🌡️</div>
    <div class="s-label">Temperatura</div>
    <div class="s-value" id="temp">--<span class="s-unit">°C</span></div>
  </div>

  <div class="sensor-card">
    <div class="s-icon">💧</div>
    <div class="s-label">Humidade Ar</div>
    <div class="s-value" id="hum">--<span  class="s-unit">%</span></div>
  </div>

  <div class="sensor-card">
    <div class="s-icon">🌧️</div>
    <div class="s-label">Chuva</div>
    <div class="s-status ok" id="chuvaStatus">--</div>
    <div style="font-size:.65rem;color:var(--muted);margin-top:4px" id="chuvaAna">ana: --</div>
  </div>

  <div class="sensor-card" style="grid-column:span 2">
    <div class="s-icon">🌱</div>
    <div class="s-label">Solo (A / B / Média)</div>
    <div style="display:flex;gap:8px;align-items:baseline">
      <div class="s-value" id="soloMedia">--<span class="s-unit">%</span></div>
      <div style="font-size:.72rem;color:var(--muted)" id="soloAB">(-- / --)</div>
    </div>
    <div class="solo-bar-wrap">
      <div class="solo-bar-bg">
        <div class="solo-bar-fill" id="soloBar" style="width:0%"></div>
        <div class="solo-bar-min" id="barMin" style="left:30%" data-v="30"></div>
        <div class="solo-bar-max" id="barMax" style="left:42%" data-v="42"></div>
      </div>
    </div>
  </div>

  <div class="sensor-card">
    <div class="s-icon">🏺</div>
    <div class="s-label">Reservatório</div>
    <div class="s-status ok" id="nivelStatus">--</div>
  </div>

</div>

<!-- IRRIGAÇÃO PROGRESS -->
<div class="section-title">Irrigação</div>
<div class="sensor-card" style="display:none" id="progCard">
  <div class="s-label">Tempo decorrido</div>
  <div class="prog-wrap">
    <div class="prog-bar-bg"><div class="prog-bar-fill" id="progBar" style="width:0%"></div></div>
    <div class="prog-text">
      <span id="progSec">0s</span>
      <span id="progMax">0s</span>
    </div>
  </div>
</div>

<!-- RELÉS -->
<div class="section-title">Relés</div>
<div class="rele-row">
  <div class="rele-card">
    <div class="rele-indicator off" id="rSeg"></div>
    <div>
      <div class="rele-label">Segurança</div>
      <div class="rele-estado" id="rSegTxt">--</div>
    </div>
  </div>
  <div class="rele-card">
    <div class="rele-indicator off" id="rBomba"></div>
    <div>
      <div class="rele-label">Bomba</div>
      <div class="rele-estado" id="rBombaTxt">--</div>
    </div>
  </div>
</div>

<!-- CONTROLO -->
<div class="section-title">Controlo Manual</div>
<div class="btn-grid">
  <button class="btn btn-ligar"  onclick="cmd('manual_on')">▶ Ligar Bomba</button>
  <button class="btn btn-parar"  onclick="cmd('manual_off')">■ Parar</button>
  <button class="btn btn-manu"   onclick="cmd('manutencao')" id="btnManu">🔧 Manutenção</button>
  <button class="btn btn-reset"  onclick="cmd('reset_timeout')">↺ Reset Timeout</button>
</div>

<!-- LOG -->
<div class="section-title">Log de Eventos</div>
<div class="log-card" id="logArea"></div>

<!-- CONFIGURAÇÕES -->
<div class="section-title">Configurações</div>
<div class="config-card">
  <div class="cfg-grid">
    <div class="cfg-item"><label>Solo mín. inicio (%)</label><input type="number" id="c_smin" value="30" min="0" max="100"></div>
    <div class="cfg-item"><label>Solo máx. parar (%)</label><input type="number" id="c_smax" value="42" min="0" max="100"></div>
    <div class="cfg-item"><label>Hora início (h)</label><input type="number" id="c_hini" value="18" min="0" max="23"></div>
    <div class="cfg-item"><label>Hora fim (h)</label><input type="number" id="c_hfim" value="22" min="0" max="23"></div>
    <div class="cfg-item"><label>Duração máx. (s)</label><input type="number" id="c_dur" value="600" min="60"></div>
    <div class="cfg-item"><label>Threshold chuva</label><input type="number" id="c_cthr" value="1500"></div>
    <div class="cfg-item"><label>Filtro chuva (s)</label><input type="number" id="c_ct" value="10" min="1"></div>
  </div>
  <div class="dias-label">Dias de irrigação</div>
  <div class="dias-row" id="diasRow">
    <button class="dia-btn" data-i="0">Dom</button>
    <button class="dia-btn" data-i="1">Seg</button>
    <button class="dia-btn" data-i="2">Ter</button>
    <button class="dia-btn" data-i="3">Qua</button>
    <button class="dia-btn" data-i="4">Qui</button>
    <button class="dia-btn" data-i="5">Sex</button>
    <button class="dia-btn" data-i="6">Sáb</button>
  </div>
  <button class="btn-salvar" onclick="salvarConfig()">💾 Salvar Configurações</button>
</div>

<div style="height:30px"></div>

)rawliteral" + htmlModalSenha() + R"rawliteral(

<script>
// ── Estado global local
let diasActivos = [true,false,false,false,false,true,true];
let emManutencao = false;

// ── Inicializar botões de dias
document.querySelectorAll('.dia-btn').forEach(btn => {
  let i = parseInt(btn.dataset.i);
  if(diasActivos[i]) btn.classList.add('on');
  btn.addEventListener('click', () => {
    diasActivos[i] = !diasActivos[i];
    btn.classList.toggle('on', diasActivos[i]);
  });
});

// ── Classificar estado → cor do badge
function classeBadge(estado) {
  if(estado.includes('IRRIGANDO') || estado.includes('MANUAL')) return 'azul';
  if(estado.includes('ERRO') || estado.includes('TIMEOUT') || estado.includes('VAZIO')) return 'vermelho';
  if(estado.includes('PAUSADO') || estado.includes('MANUTEN') || estado.includes('IDEAL')) return 'amarelo';
  return 'verde';
}

// ── Actualizar interface
function actualizar() {
  fetch('/estado')
    .then(r => r.json())
    .then(d => {

      // Relógio
      document.getElementById('hora').textContent    = d.hora;
      document.getElementById('dataDia').textContent = d.dia_semana + ' · ' + d.data;

      // Badge estado
      const badge = document.getElementById('badge');
      badge.className = 'badge ' + classeBadge(d.estado);
      document.getElementById('badgeTxt').textContent = d.estado;

      // Sensores
      document.getElementById('temp').innerHTML = d.temperatura.toFixed(1) + '<span class="s-unit">°C</span>';
      document.getElementById('hum').innerHTML  = d.humidade_ar.toFixed(1) + '<span class="s-unit">%</span>';

      // Solo
      document.getElementById('soloMedia').innerHTML = d.solo_media + '<span class="s-unit">%</span>';
      document.getElementById('soloAB').textContent  = '(' + d.solo_a + ' / ' + d.solo_b + ')';
      document.getElementById('soloBar').style.width = d.solo_media + '%';
      document.getElementById('barMin').style.left   = d.solo_min + '%';
      document.getElementById('barMin').setAttribute('data-v', d.solo_min);
      document.getElementById('barMax').style.left   = d.solo_max + '%';
      document.getElementById('barMax').setAttribute('data-v', d.solo_max);

      // Chuva
      const cs = document.getElementById('chuvaStatus');
      if(d.chuva_valida) { cs.textContent='VÁLIDA'; cs.className='s-status erro'; }
      else if(d.chuva_dig){ cs.textContent='FRACA'; cs.className='s-status alerta'; }
      else                 { cs.textContent='SECA';  cs.className='s-status ok'; }
      document.getElementById('chuvaAna').textContent = 'ana: ' + d.chuva_ana;

      // Nível
      const ns = document.getElementById('nivelStatus');
      ns.textContent  = d.nivel_ok ? 'OK ✓' : 'VAZIO ✗';
      ns.className    = 's-status ' + (d.nivel_ok ? 'ok' : 'erro');

      // Relés
      document.getElementById('rSeg').className    = 'rele-indicator ' + (d.rele_seg   ? 'on':'off');
      document.getElementById('rSegTxt').textContent = d.rele_seg   ? 'LIGADO':'DESLIGADO';
      document.getElementById('rBomba').className  = 'rele-indicator ' + (d.rele_bomba ? 'on':'off');
      document.getElementById('rBombaTxt').textContent = d.rele_bomba ? 'LIGADA':'DESLIGADA';

      // Progresso rega
      const pc = document.getElementById('progCard');
      if(d.irrigando) {
        pc.style.display = 'block';
        let pct = Math.min(100, (d.decorrido / d.duracao_max) * 100);
        document.getElementById('progBar').style.width = pct + '%';
        document.getElementById('progSec').textContent = d.decorrido + 's';
        document.getElementById('progMax').textContent = d.duracao_max + 's';
      } else {
        pc.style.display = 'none';
      }

      // Logs
      const la = document.getElementById('logArea');
      la.innerHTML = '';
      let logs = [...d.logs].reverse();
      if(logs.length === 0) {
        la.innerHTML = '<div class="log-entry" style="color:#2a3a48">Sem eventos...</div>';
      } else {
        logs.forEach(l => {
          const parts = l.match(/^(\d{2}\/\d{2} \d{2}:\d{2}:\d{2})\s+(.*)$/);
          const div = document.createElement('div');
          div.className = 'log-entry';
          if(parts) {
            div.innerHTML = '<span class="log-ts">' + parts[1] + '</span>' + parts[2];
          } else {
            div.textContent = l;
          }
          la.appendChild(div);
        });
      }

      // Config inputs (na primeira carga)
      if(!window._cfgCarregado) {
        document.getElementById('c_smin').value = d.solo_min;
        document.getElementById('c_smax').value = d.solo_max;
        document.getElementById('c_hini').value = d.hora_ini;
        document.getElementById('c_hfim').value = d.hora_fim;
        window._cfgCarregado = true;
      }

      document.getElementById('connDot').style.background = '#00e5a0';
    })
    .catch(() => {
      document.getElementById('connDot').style.background = '#ff3c5a';
    });
}

// ── Comandos
function cmd(action) {
  if(action === 'manutencao') {
    emManutencao = !emManutencao;
    document.getElementById('btnManu').style.background = emManutencao ? '#ffaa0022' : '';
  }
  fetch('/cmd?action=' + action).then(() => actualizar());
}

// ── Salvar configurações
function salvarConfig() {
  const params = new URLSearchParams({
    solo_min:  document.getElementById('c_smin').value,
    solo_max:  document.getElementById('c_smax').value,
    hr_ini:    document.getElementById('c_hini').value,
    hr_fim:    document.getElementById('c_hfim').value,
    duracao:   document.getElementById('c_dur').value,
    chuva_thr: document.getElementById('c_cthr').value,
    chuva_t:   document.getElementById('c_ct').value,
    dias:      diasActivos.map(Number).join(',')
  });
  fetch('/config?' + params.toString())
    .then(() => {
      window._cfgCarregado = false;
      const btn = document.querySelector('.btn-salvar');
      btn.textContent = '✓ Salvo!';
      setTimeout(() => btn.textContent = '💾 Salvar Configurações', 2000);
    });
}

// Inicia actualizações
actualizar();
setInterval(actualizar, 2000);
</script>
</body>
</html>
)rawliteral";
}


// ================================================================
//  MÓDULO: WEB SERVER
// ================================================================
void iniciarWebServer() {


  // ── AUTENTICAÇÃO — servidor colecta headers Cookie
const char* headers[] = {"Cookie"};
server.collectHeaders(headers, 1);
  // Página de login
  server.on("/login", HTTP_GET, []() {
    server.send(200, "text/html; charset=utf-8",
      paginaLogin(!authTemSenha(), false));
  });

  // POST login
  server.on("/auth/login", HTTP_POST, []() {
    String senha = server.arg("senha");
    if (authVerificar(senha)) {
      authSessaoToken = authGerarToken();
      server.sendHeader("Set-Cookie",
        "irl_session=" + authSessaoToken + "; Path=/; Max-Age=86400");
      server.sendHeader("Location", "/");
      server.send(302, "text/plain", "");
      adicionarLog("AUTH: login bem-sucedido");
    } else {
      server.send(200, "text/html; charset=utf-8",
        paginaLogin(false, true));
      adicionarLog("AUTH: tentativa de login falhada");
    }
  });

  // POST setup (primeiro acesso)
  server.on("/auth/setup", HTTP_POST, []() {
    if (authTemSenha()) {
      server.sendHeader("Location", "/login");
      server.send(302, "text/plain", "");
      return;
    }
    String senha    = server.arg("senha");
    String confirmar = server.arg("confirmar");
    if (senha != confirmar || senha.length() < 4) {
      server.send(200, "text/html; charset=utf-8",
        paginaLogin(true, true));
      return;
    }
    authSalvar(authHash(senha));
    authSessaoToken = authGerarToken();
    server.sendHeader("Set-Cookie",
      "irl_session=" + authSessaoToken + "; Path=/; Max-Age=86400");
    server.sendHeader("Location", "/");
    server.send(302, "text/plain", "");
    adicionarLog("AUTH: senha criada com sucesso");
  });

  // Mudar senha
  server.on("/auth/change", HTTP_GET, []() {
    if (!authPedidoAutorizado()) { server.send(401, "text/plain", "naoAutorizado"); return; }
    String atual     = server.arg("atual");
    String nova      = server.arg("nova");
    String confirmar = server.arg("confirmar");
    if (!authVerificar(atual))         { server.send(200, "text/plain", "erroAtual");  return; }
    if (nova != confirmar)             { server.send(200, "text/plain", "erroMatch");  return; }
    if (nova.length() < 4)            { server.send(200, "text/plain", "erroCurta");  return; }
    authSalvar(authHash(nova));
    authSessaoToken = authGerarToken();
    server.sendHeader("Set-Cookie",
      "irl_session=" + authSessaoToken + "; Path=/; Max-Age=86400");
    server.send(200, "text/plain", "ok");
    adicionarLog("AUTH: senha alterada");
  });

  // Logout
  server.on("/auth/logout", HTTP_GET, []() {
    authSessaoToken = "";
    server.sendHeader("Set-Cookie", "irl_session=; Path=/; Max-Age=0");
    server.sendHeader("Location", "/login");
    server.send(302, "text/plain", "");
    adicionarLog("AUTH: sessão encerrada");
  });

  // Dashboard principal — protegido
  server.on("/", HTTP_GET, []() {
    if (!authTemSenha()) {
      server.sendHeader("Location", "/login");
      server.send(302, "text/plain", "");
      return;
    }
    if (!authPedidoAutorizado()) {
      server.sendHeader("Location", "/login");
      server.send(302, "text/plain", "");
      return;
    }
    server.send(200, "text/html; charset=utf-8", paginaHTML());
  });

  // Estado em JSON — protegido
  server.on("/estado", HTTP_GET, []() {
    if (!authPedidoAutorizado()) { server.send(401, "text/plain", "naoAutorizado"); return; }
    server.sendHeader("Access-Control-Allow-Origin", "*");
    server.send(200, "application/json", estadoJSON());
  });

  // Comandos manuais — protegidos
  server.on("/cmd", HTTP_GET, []() {
    if (!authPedidoAutorizado()) { server.send(401, "text/plain", "naoAutorizado"); return; }
    String action = server.arg("action");

    if (action == "manual_on") {
      if (estadoAtual == TIMEOUT_SEGURANCA) {
        server.send(200, "text/plain", "timeout_ativo");
        return;
      }
      bomba_manual = true;
      if (estadoAtual != MODO_MANUAL) estadoAtual = IDLE;
      adicionarLog("CMD web: LIGAR bomba manual");
    }
    else if (action == "manual_off") {
      bomba_manual = false;
      controlarReles(false, false);
      estadoAtual = IDLE;
      adicionarLog("CMD web: DESLIGAR bomba");
    }
    else if (action == "manutencao") {
      modo_manutencao = !modo_manutencao;
      if (!modo_manutencao) controlarReles(false, false);
      estadoAtual = IDLE;
      adicionarLog("CMD web: manutenção " + String(modo_manutencao ? "ON" : "OFF"));
    }
    else if (action == "reset_timeout") {
      if (estadoAtual == TIMEOUT_SEGURANCA) {
        estadoAtual = IDLE;
        adicionarLog("CMD web: timeout resetado manualmente");
      }
    }
    server.send(200, "text/plain", "ok");
  });

  // Salvar configurações — protegido
  server.on("/config", HTTP_GET, []() {
    if (!authPedidoAutorizado()) { server.send(401, "text/plain", "naoAutorizado"); return; }
    if (server.hasArg("solo_min"))  cfg.solo_min         = server.arg("solo_min").toInt();
    if (server.hasArg("solo_max"))  cfg.solo_max         = server.arg("solo_max").toInt();
    if (server.hasArg("hr_ini"))    cfg.rega_hora_ini    = server.arg("hr_ini").toInt();
    if (server.hasArg("hr_fim"))    cfg.rega_hora_fim    = server.arg("hr_fim").toInt();
    if (server.hasArg("duracao"))   cfg.rega_duracao_max = server.arg("duracao").toInt();
    if (server.hasArg("chuva_thr")) cfg.chuva_threshold  = server.arg("chuva_thr").toInt();
    if (server.hasArg("chuva_t"))   cfg.chuva_tempo_s    = server.arg("chuva_t").toInt();

    if (server.hasArg("dias")) {
      String s = server.arg("dias"); // "1,0,0,0,0,1,1"
      int idx = 0, start = 0;
      for (int i = 0; i <= (int)s.length() && idx < 7; i++) {
        if (i == (int)s.length() || s[i] == ',') {
          cfg.dias[idx++] = (s.substring(start, i).toInt() == 1);
          start = i + 1;
        }
      }
    }
    salvarConfig();
    server.send(200, "text/plain", "ok");
  });

  server.begin();
  Serial.print("[Web] Dashboard em: http://");
  Serial.println(WiFi.localIP().toString());
}
