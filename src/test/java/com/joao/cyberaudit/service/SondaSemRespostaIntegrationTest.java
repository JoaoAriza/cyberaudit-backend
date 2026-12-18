package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.CertTransparencyResult;
import com.joao.cyberaudit.model.SSLInfo;
import com.joao.cyberaudit.model.ScanCheck;
import com.joao.cyberaudit.model.ScanResult;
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
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * O que o laudo diz quando o security.txt ou o robots.txt não responde.
 *
 * Regressão do BUG-23 (cyberaudit-qa), do scan inteiro para fora: módulo {@code ERROR},
 * nome no aviso de resultado parcial, nenhum achado e nenhum desconto sobre o arquivo.
 * As sondas em si estão em {@link SondaSemRespostaTest}.
 *
 * Nada daqui sai da máquina: o alvo é um servidor em 127.0.0.1, e os módulos que falam
 * com a internet (SSL, CVE, CT, DNS, subdomínios, hosts relacionados) são mocks.
 */
@SpringBootTest
@ActiveProfiles("test")
class SondaSemRespostaIntegrationTest {

    /** Corpo especial: derruba a conexão sem responder. */
    private static final String DERRUBA = "<<derruba>>";

    @MockitoBean private SSLService sslService;
    @MockitoBean private CVECorrelationService cveCorrelationService;
    @MockitoBean private CertTransparencyService certTransparencyService;
    @MockitoBean private DnsSecurityService dnsSecurityService;
    @MockitoBean private SubdomainTakeoverService subdomainTakeoverService;
    @MockitoBean private RelatedHostsHeaderService relatedHostsHeaderService;

    @Autowired private ScanOrchestrator orchestrator;

    /** Caminho → corpo com 200. {@code /admin/} responde 403. O resto, 404. */
    private final Map<String, String> arquivos = new ConcurrentHashMap<>();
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

        arquivos.put("/", "<html><body>ok</body></html>");
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.setExecutor(threads);
        servidor.createContext("/", troca -> {
            String caminho = troca.getRequestURI().getPath();
            String corpo = arquivos.get(caminho);
            if (!DERRUBA.equals(corpo)) {
                int status = "/admin/".equals(caminho) ? 403 : corpo != null ? 200 : 404;
                byte[] bytes = (corpo != null ? corpo : "x").getBytes(StandardCharsets.UTF_8);
                troca.getResponseHeaders().set("Content-Type",
                        "/".equals(caminho) ? "text/html" : "text/plain");
                troca.sendResponseHeaders(status, bytes.length);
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

    private ScanResult scan() throws Exception {
        return orchestrator.execute(
                "http://127.0.0.1:" + servidor.getAddress().getPort() + "/", false, null, true);
    }

    private static String estado(ScanResult r, ScanCheck check) {
        return r.getModuleStatus().get(check.name());
    }

    private static boolean temAchado(ScanResult r, String trecho) {
        return r.getScore().getIssues().stream().anyMatch(i -> i.getTitle().contains(trecho));
    }

    private static String avisoParcial(ScanResult r) {
        return r.getScore().getNotes().stream()
                .filter(n -> n.contains("Resultado parcial")).findFirst().orElse("");
    }

    private static boolean temDesconto(ScanResult r, String trecho) {
        return r.getScore().getNotes().stream()
                .anyMatch(n -> n.contains(trecho) && !n.contains("Resultado parcial"));
    }

    @Test
    @DisplayName("controle: os dois arquivos com 404 são 'ausentes' verificados, e o security.txt custa 1")
    void ausentesDeVerdade() throws Exception {
        ScanResult r = scan();

        assertEquals("OK", estado(r, ScanCheck.SECURITY_TXT));
        assertEquals("OK", estado(r, ScanCheck.ROBOTS));
        assertEquals(Boolean.FALSE, r.getSecurityTxtPresent());
        assertEquals(Boolean.FALSE, r.getRobotsTxtPresent());
        assertTrue(temAchado(r, "security.txt"));
        assertTrue(temDesconto(r, "security.txt"));
        assertEquals("", avisoParcial(r));
    }

    @Test
    @DisplayName("security.txt sem resposta: ERROR, no aviso parcial, sem achado e sem desconto")
    void securityTxtSemResposta() throws Exception {
        int notaComAusente = scan().getScore().getScore();

        arquivos.put("/.well-known/security.txt", DERRUBA);
        ScanResult r = scan();

        assertEquals("ERROR", estado(r, ScanCheck.SECURITY_TXT));
        assertEquals("OK", estado(r, ScanCheck.ROBOTS), "o robots.txt respondeu");
        assertNull(r.getSecurityTxtPresent(), "null é 'não verificado'");
        assertFalse(temAchado(r, "security.txt"));
        assertFalse(temDesconto(r, "security.txt"));
        assertEquals(notaComAusente + 1, r.getScore().getScore(), "o -1 do arquivo ausente não pode entrar");
        assertTrue(avisoParcial(r).contains("security.txt"), avisoParcial(r));
        assertTrue(r.getDegradedModules().contains("recon"));
        assertTrue(r.getCompliance().getLgpdItems().stream()
                        .flatMap(i -> i.getFindings().stream()).noneMatch(f -> f.contains("security.txt")),
                "a conformidade também não pode afirmar a ausência");
    }

    @Test
    @DisplayName("robots.txt sem resposta: ERROR, no aviso parcial, presença não verificada")
    void robotsSemResposta() throws Exception {
        arquivos.put("/robots.txt", DERRUBA);
        ScanResult r = scan();

        assertEquals("ERROR", estado(r, ScanCheck.ROBOTS));
        assertEquals("OK", estado(r, ScanCheck.SECURITY_TXT));
        assertNull(r.getRobotsTxtPresent());
        assertFalse(temAchado(r, "robots.txt"));
        assertTrue(avisoParcial(r).contains("robots.txt"), avisoParcial(r));
    }

    @Test
    @DisplayName("um caminho confirmado e outro sem resposta: o achado fica, e o módulo sai ERROR")
    void robotsParcial() throws Exception {
        arquivos.put("/robots.txt", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n");
        arquivos.put("/backup/", DERRUBA);
        ScanResult r = scan();

        assertEquals("ERROR", estado(r, ScanCheck.ROBOTS));
        assertEquals(Boolean.TRUE, r.getRobotsTxtPresent());
        assertEquals(List.of("/admin/"), r.getSensitiveRobotsPaths());
        assertTrue(temAchado(r, "robots.txt"), "o que foi confirmado continua no laudo");
        assertTrue(avisoParcial(r).contains("robots.txt"), avisoParcial(r));
    }
}
