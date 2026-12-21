package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.test.util.ReflectionTestUtils;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * BUG-27: path traversal, SSRF, host header, CRLF e exposição de código descontavam na nota,
 * mas não entravam em {@code score.issues}. O piso de risco só olha essa lista, então um
 * achado CRITICAL saía com risco MEDIUM.
 */
class AchadosNaListaTest {

    private final MessageCatalog catalog = catalogoReal();
    private final ScoreService scoreService = new ScoreService(catalog);

    private static MessageCatalog catalogoReal() {
        var fonte = new ResourceBundleMessageSource();
        fonte.setBasename("messages");
        fonte.setDefaultEncoding("UTF-8");
        fonte.setFallbackToSystemLocale(false);
        return new MessageCatalog(fonte);
    }

    @BeforeEach
    void fixaIdioma() {
        LocaleContextHolder.setLocale(Locale.forLanguageTag("pt-BR"));
    }

    @AfterEach
    void limpaIdioma() {
        LocaleContextHolder.resetLocaleContext();
    }

    /** Alvo impecável (nota 100), só com o que cada teste acrescenta. */
    private ScoreResult calcula(List<PathTraversalFinding> traversal, List<SsrfFinding> ssrf,
                                List<HostHeaderFinding> hostHeader, List<SourceMapFinding> sourceMap,
                                List<CrlfFinding> crlf, List<SensitiveFileFinding> arquivos) {
        return scoreService.calculate(
                new SSLInfo(true, true, "2030-01-01", 300, "Certificado válido", 365),
                new TlsDetails("TLSv1.3", "TLS_AES_256_GCM_SHA384", false, "OK"),
                Map.of("Strict-Transport-Security", "max-age=31536000",
                        "Content-Security-Policy", "default-src 'self'",
                        "X-Frame-Options", "DENY",
                        "X-Content-Type-Options", "nosniff",
                        "Referrer-Policy", "no-referrer",
                        "Permissions-Policy", "camera=()"),
                true, true, true, false, false, false, List.of(),
                null, List.of(), List.of(), false,
                arquivos, List.of(), true,
                List.of(), List.of(), null, null,
                List.of(), List.of(), List.of(), List.of(),
                traversal, ssrf, hostHeader, sourceMap, crlf);
    }

    private ScoreResult comTraversal(String... parametros) {
        return calcula(java.util.Arrays.stream(parametros).map(p -> PathTraversalFinding.builder()
                        .parameter(p).payload("../../etc/passwd").target("/etc/passwd").severity("CRITICAL").build()).toList(),
                List.of(), List.of(), List.of(), List.of(), List.of());
    }

    private ScoreResult comHostHeader(String severidade) {
        return calcula(List.of(), List.of(), List.of(HostHeaderFinding.builder()
                .injectedHeader("X-Forwarded-Host").reflectionPoint("LOCATION").severity(severidade).build()),
                List.of(), List.of(), List.of());
    }

    private ScoreResult comSourceMap(String tipo, String caminho, String severidade, SensitiveFileFinding... arquivos) {
        return calcula(List.of(), List.of(), List.of(), List.of(SourceMapFinding.builder()
                .type(tipo).url("https://example.com" + caminho).severity(severidade).build()),
                List.of(), List.of(arquivos));
    }

    private static SensitiveFileFinding arquivo(String caminho, String severidade) {
        return new SensitiveFileFinding(caminho, 200, "EXPOSED", "", severidade);
    }

    /** Um achado só na lista, com os três textos resolvidos e o desconto que já existia. */
    private static void confere(ScoreResult r, String id, String severidade, String noTitulo, int nota, RiskLevel risco) {
        assertEquals(1, r.getIssues().size(), "o alvo só tem essa falha");
        SecurityIssue i = r.getIssues().get(0);
        assertEquals(id, i.getId());
        assertEquals(severidade, i.getSeverity());
        assertTrue(i.getTitle().contains(noTitulo), i.getTitle());
        for (String texto : List.of(i.getTitle(), i.getImpact(), i.getRecommendation())) {
            assertFalse(texto.contains("issue.") || texto.contains("{0}") || texto.contains("''"), texto);
        }
        assertEquals(nota, r.getScore(), "o desconto já existia e não muda");
        assertEquals(risco, r.getRiskLevel());
    }

    @Test
    @DisplayName("controle: o alvo sem falha tem nota 100, risco SECURE e lista vazia")
    void controle() {
        ScoreResult r = comTraversal();
        assertEquals(100, r.getScore());
        assertEquals(RiskLevel.SECURE, r.getRiskLevel());
        assertTrue(r.getIssues().isEmpty());
    }

    @Test
    @DisplayName("path traversal entra na lista e garante risco HIGH")
    void pathTraversal() {
        confere(comTraversal("file"), "PATH_TRAVERSAL", "CRITICAL", "'file'", 85, RiskLevel.HIGH);
    }

    @Test
    @DisplayName("SSRF entra na lista e garante risco HIGH")
    void ssrf() {
        confere(calcula(List.of(), List.of(SsrfFinding.builder().parameter("url").indicator("AWS_METADATA")
                        .severity("CRITICAL").build()), List.of(), List.of(), List.of(), List.of()),
                "SSRF", "CRITICAL", "'url'", 85, RiskLevel.HIGH);
    }

    @Test
    @DisplayName("host header explorável entra na lista e garante risco MEDIUM")
    void hostHeader() {
        confere(comHostHeader("HIGH"), "HOST_HEADER", "HIGH", "X-Forwarded-Host", 90, RiskLevel.MEDIUM);
    }

    @Test
    @DisplayName("CRLF entra na lista e garante risco MEDIUM")
    void crlf() {
        confere(calcula(List.of(), List.of(), List.of(), List.of(), List.of(CrlfFinding.builder()
                        .parameter("lang").injectionType("CRLF_HEADER").severity("HIGH").build()), List.of()),
                "CRLF", "HIGH", "'lang'", 88, RiskLevel.MEDIUM);
    }

    @Test
    @DisplayName("source map, Actuator e debug entram na lista, cada um com o seu texto")
    void exposicaoDeCodigo() {
        confere(comSourceMap("SOURCE_MAP_FILE", "/app.js.map", "HIGH"),
                "SOURCE_MAP_FILE", "HIGH", "/app.js.map", 92, RiskLevel.MEDIUM);
        confere(comSourceMap("SOURCE_MAP_HEADER", "/app.js", "HIGH"),
                "SOURCE_MAP_HEADER", "HIGH", "/app.js", 92, RiskLevel.MEDIUM);
        confere(comSourceMap("ACTUATOR", "/actuator/heapdump", "HIGH"),
                "ACTUATOR", "HIGH", "/actuator/heapdump", 92, RiskLevel.MEDIUM);
        confere(comSourceMap("DEBUG_ENDPOINT", "/_profiler", "MEDIUM"),
                "DEBUG_ENDPOINT", "MEDIUM", "/_profiler", 96, RiskLevel.SECURE);
    }

    @Test
    @DisplayName("controle: host refletido só no corpo é informativo, não desconta nem entra na lista")
    void hostHeaderSoNoCorpo() {
        ScoreResult r = comHostHeader("LOW");
        assertEquals(100, r.getScore());
        assertTrue(r.getIssues().isEmpty());
    }

    @Test
    @DisplayName("cada parâmetro vulnerável é um achado, e a nota respeita o teto")
    void umAchadoPorParametro() {
        ScoreResult r = comTraversal("file", "page");
        assertEquals(2, r.getIssues().size());
        assertEquals(80, r.getScore());
    }

    @Test
    @DisplayName("endereço que já está na lista como arquivo sensível não aparece duas vezes")
    void semRepetirArquivoSensivel() {
        ScoreResult r = comSourceMap("DEBUG_ENDPOINT", "/.env", "MEDIUM", arquivo("/.env", "CRITICAL"));
        assertEquals(List.of("SENSITIVE_FILE_EXPOSED"), r.getIssues().stream().map(SecurityIssue::getId).toList());
        assertEquals(66, r.getScore(), "a nota segue com os dois descontos de antes");
    }

    @Test
    @DisplayName("se o source map julga o endereço mais grave, ele entra: o piso depende disso")
    void maisGraveQueOArquivoSensivelEntra() {
        ScoreResult r = comSourceMap("ACTUATOR", "/actuator/mappings", "HIGH", arquivo("/actuator/mappings", "MEDIUM"));
        assertTrue(r.getIssues().stream().anyMatch(i -> "ACTUATOR".equals(i.getId())));
        assertEquals(RiskLevel.MEDIUM, r.getRiskLevel());
    }

    @Test
    @DisplayName("os textos seguem o idioma do pedido")
    void textosEmIngles() {
        LocaleContextHolder.setLocale(Locale.ENGLISH);
        SecurityIssue i = comTraversal("file").getIssues().get(0);
        assertEquals("Path traversal in parameter 'file'", i.getTitle());
        assertTrue(i.getImpact().startsWith("The parameter accepts a path"), i.getImpact());
    }

    @Test
    @DisplayName("o crítico aparece nos dois e-mails, mesmo com cinco achados antes dele na lista")
    void criticoNosEmails() {
        List<SecurityIssue> issues = new ArrayList<>();
        for (int n = 1; n <= 5; n++) issues.add(new SecurityIssue("H" + n, "achado alto " + n, "HIGH", "", ""));
        issues.addAll(comTraversal("file").getIssues());
        ScanResult scan = ScanResult.builder().url("https://example.com")
                .score(new ScoreResult(40, RiskLevel.HIGH, List.of(), issues)).build();

        List<String> enviados = new ArrayList<>();
        EmailService email = new EmailService((from, to, assunto, html) -> enviados.add(html), catalog);
        ReflectionTestUtils.setField(email, "enabled", true);
        email.sendScanComplete("a@b.com", "Ana", scan);
        email.sendDegradationAlert("a@b.com", "Ana", "example.com", 80, 40, "HIGH", "motivo", scan);

        assertEquals(2, enviados.size());
        for (String html : enviados) {
            assertTrue(html.contains("Path traversal no par"), "o achado mais grave ficou de fora do e-mail");
            assertTrue(html.contains("achado alto 4") && !html.contains("achado alto 5"), "seguem cinco achados");
        }
    }
}
