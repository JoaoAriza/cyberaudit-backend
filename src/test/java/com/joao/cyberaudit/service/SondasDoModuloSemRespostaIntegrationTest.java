package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.CertTransparencyResult;
import com.joao.cyberaudit.model.HttpMethodFinding;
import com.joao.cyberaudit.model.RiskLevel;
import com.joao.cyberaudit.model.SSLInfo;
import com.joao.cyberaudit.model.ScanChange;
import com.joao.cyberaudit.model.ScanCheck;
import com.joao.cyberaudit.model.ScanResult;
import com.joao.cyberaudit.model.ScoreResult;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * O que o laudo diz quando as sondas dos módulos não têm resposta.
 *
 * Regressão do BUG-25 (cyberaudit-qa), do scan inteiro para fora: módulo {@code ERROR},
 * nome no aviso de resultado parcial, nenhuma afirmação sobre o que não foi verificado.
 * As sondas em si estão em {@link SondasDoModuloSemRespostaTest}.
 *
 * Nada daqui sai da máquina: o alvo é um servidor em 127.0.0.1, e os módulos que falam
 * com a internet ou varrem portas são mocks.
 */
@SpringBootTest
@ActiveProfiles("test")
class SondasDoModuloSemRespostaIntegrationTest {

    /** Página com os parâmetros que as sondas de path traversal e SSRF procuram. */
    private static final String PAGINA = "/?file=a&url=b";

    private static final List<ScanCheck> PASSIVOS = List.of(
            ScanCheck.HTTP_METHODS, ScanCheck.DIRECTORY_LISTING, ScanCheck.SOURCE_MAPS,
            ScanCheck.HOST_HEADER, ScanCheck.API_DOCS, ScanCheck.GRAPHQL);
    private static final List<ScanCheck> ATIVOS = List.of(
            ScanCheck.CORS, ScanCheck.SENSITIVE_FILES, ScanCheck.WAF, ScanCheck.OPEN_REDIRECT,
            ScanCheck.CRLF, ScanCheck.REFLECTED_XSS, ScanCheck.DB_ERROR,
            ScanCheck.PATH_TRAVERSAL, ScanCheck.SSRF);

    @MockitoBean private SSLService sslService;
    @MockitoBean private CVECorrelationService cveCorrelationService;
    @MockitoBean private CertTransparencyService certTransparencyService;
    @MockitoBean private DnsSecurityService dnsSecurityService;
    @MockitoBean private SubdomainTakeoverService subdomainTakeoverService;
    @MockitoBean private RelatedHostsHeaderService relatedHostsHeaderService;
    @MockitoBean private PortScanService portScanService;
    @MockitoBean private DomainProtectionService domainProtectionService;
    @MockitoBean private ScanHistoryService scanHistoryService;

    @Autowired private ScanOrchestrator orchestrator;

    /** Pedidos que caem sem resposta. A página e o resto dos caminhos (404) respondem. */
    private volatile Predicate<HttpExchange> derruba = troca -> false;
    private final ExecutorService threads = Executors.newCachedThreadPool();
    private HttpServer servidor;

    @BeforeEach
    void prepara() throws IOException {
        SsrfGuard.setTestAllowlist(Set.of("127.0.0.1"));
        when(sslService.checkSSL(anyString()))
                .thenReturn(new SSLInfo(true, false, null, 0, "handshake falhou (mock do teste)"));
        when(cveCorrelationService.correlacionar(any()))
                .thenReturn(new CVECorrelationService.Correlacao(List.of(), true));
        when(certTransparencyService.scan(anyString(), any()))
                .thenReturn(CertTransparencyResult.builder().build());
        when(domainProtectionService.isOwnershipVerified(anyString(), any())).thenReturn(true);
        when(scanHistoryService.findLastResult(anyString(), anyString(), anyBoolean(), any()))
                .thenReturn(Optional.empty());

        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.setExecutor(threads);
        servidor.createContext("/", troca -> {
            if (!derruba.test(troca)) {
                boolean pagina = "GET".equals(troca.getRequestMethod())
                        && "/".equals(troca.getRequestURI().getPath());
                byte[] bytes = (pagina ? "<html><body>ok</body></html>" : "x").getBytes(StandardCharsets.UTF_8);
                troca.getResponseHeaders().set("Content-Type", pagina ? "text/html" : "text/plain");
                troca.sendResponseHeaders(pagina ? 200 : 404, bytes.length);
                troca.getResponseBody().write(bytes);
            }
            troca.close();
        });
        servidor.start();
    }

    @AfterEach
    void limpa() {
        servidor.stop(0);
        threads.shutdownNow();
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private ScanResult scan(boolean ativo) {
        return orchestrator.execute(
                "http://127.0.0.1:" + servidor.getAddress().getPort() + PAGINA, ativo, null, true);
    }

    /** Só a visita normal à página responde: as sondas mudam a URL, o método ou um header. */
    private static boolean ehSonda(HttpExchange troca) {
        return !"GET".equals(troca.getRequestMethod())
                || !PAGINA.equals(troca.getRequestURI().toString())
                || troca.getRequestHeaders().containsKey("Origin")
                || troca.getRequestHeaders().keySet().stream()
                        .anyMatch(h -> h.startsWith("X-"));
    }

    private static String estado(ScanResult r, ScanCheck check) {
        return r.getModuleStatus().get(check.name());
    }

    private static boolean temAchado(ScanResult r, String id) {
        return r.getScore().getIssues().stream().anyMatch(i -> id.equals(i.getId()));
    }

    private static String avisoParcial(ScanResult r) {
        return r.getScore().getNotes().stream()
                .filter(n -> n.contains("Resultado parcial")).findFirst().orElse("");
    }

    @Test
    @DisplayName("controle: com tudo respondendo, os 15 módulos são OK e não há aviso parcial")
    void tudoRespondeu() {
        ScanResult r = scan(true);

        for (ScanCheck c : PASSIVOS) assertEquals("OK", estado(r, c), c.name());
        for (ScanCheck c : ATIVOS)   assertEquals("OK", estado(r, c), c.name());
        assertEquals("", avisoParcial(r));
        assertTrue(temAchado(r, "NO_WAF_DETECTED"), "verificado e não achado continua sendo achado");
    }

    @Test
    @DisplayName("só a página respondeu: os 15 módulos saem ERROR e o laudo não afirma nada sobre eles")
    void soAPaginaRespondeu() {
        derruba = SondasDoModuloSemRespostaIntegrationTest::ehSonda;
        ScanResult r = scan(true);

        assertEquals("OK", estado(r, ScanCheck.HTTP_FETCH), "a página respondeu");
        for (ScanCheck c : PASSIVOS) assertEquals("ERROR", estado(r, c), c.name());
        for (ScanCheck c : ATIVOS)   assertEquals("ERROR", estado(r, c), c.name());

        String aviso = avisoParcial(r);
        for (String nome : List.of("Documentação de API", "Métodos HTTP", "Arquivos sensíveis", "Detecção de WAF", "CORS"))
            assertTrue(aviso.contains(nome), nome + " fora do aviso: " + aviso);
        assertTrue(r.getDegradedModules().containsAll(List.of("apidocs", "http", "dirlist",
                "sourcemap", "hostheader", "graphql", "active", "redirect", "crlf", "traversal", "ssrf")));

        assertFalse(temAchado(r, "NO_WAF_DETECTED"), "sem resposta não dá para dizer que não há WAF");
        // O contrato do JSON não muda: lista vazia, e quem diz "não verificado" é o estado.
        assertEquals(List.of(), r.getApiDocsExposure());
        assertEquals(List.of(), r.getDangerousHttpMethods());
        assertEquals(List.of(), r.getSensitiveFiles());
    }

    @Test
    @DisplayName("scan passivo: um caminho de documentação sem resposta marca só esse módulo")
    void umCaminhoSemResposta() {
        derruba = troca -> "/v3/api-docs".equals(troca.getRequestURI().getPath());
        ScanResult r = scan(false);

        assertEquals("ERROR", estado(r, ScanCheck.API_DOCS));
        for (ScanCheck c : PASSIVOS)
            if (c != ScanCheck.API_DOCS) assertEquals("OK", estado(r, c), c.name());
        assertTrue(avisoParcial(r).contains("Documentação de API"), avisoParcial(r));
    }

    // ── Mudanças desde o último scan ────────────────────────────────────────

    private void scanAnteriorComPut() {
        ScanResult anterior = ScanResult.builder()
                .score(new ScoreResult(70, RiskLevel.MEDIUM, List.of(), List.of()))
                .dangerousHttpMethods(List.of(new HttpMethodFinding("PUT", 200, true, "HIGH", "x")))
                .moduleStatus(Map.of(ScanCheck.HTTP_METHODS.name(), "OK"))
                .build();
        when(scanHistoryService.findLastResult(anyString(), anyString(), anyBoolean(), any()))
                .thenReturn(Optional.of(anterior));
    }

    private static List<String> mudancasDeMetodo(ScanResult r) {
        return r.getChanges().stream()
                .filter(c -> "HTTP METHODS".equals(c.getCategory()))
                .map(ScanChange::getChangeType).toList();
    }

    @Test
    @DisplayName("o PUT que a sonda não conseguiu testar não sai como 'melhorou'")
    void metodoSemRespostaNaoEhMelhora() {
        scanAnteriorComPut();
        derruba = troca -> !"GET".equals(troca.getRequestMethod());
        assertEquals(List.of(), mudancasDeMetodo(scan(false)));
    }

    @Test
    @DisplayName("controle: o PUT que passou a ser recusado sai como 'melhorou'")
    void metodoRecusadoEhMelhora() {
        scanAnteriorComPut();
        assertEquals(List.of("IMPROVED"), mudancasDeMetodo(scan(false)));
    }
}
