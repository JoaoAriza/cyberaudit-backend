package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.CertTransparencyResult;
import com.joao.cyberaudit.model.OpenRedirectFinding;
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
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;

/**
 * O laudo de uma página que redireciona para qualquer endereço: open redirect, e não SSRF.
 *
 * Regressão do BUG-39 (cyberaudit-qa), do scan inteiro. Aqui aparece o que as sondas
 * sozinhas não mostram: o scan segue o redirecionamento da própria página pedida, e os
 * módulos recebem o endereço de chegada. Ver {@link OpenRedirectPaginaPedidaTest} e
 * {@link SsrfEnderecoNoLocationTest}.
 *
 * Nada daqui sai da máquina: o alvo é um servidor em 127.0.0.1, e os módulos que falam
 * com a internet ou varrem portas são mocks.
 */
@SpringBootTest
@ActiveProfiles("test")
class OpenRedirectPaginaPedidaIntegrationTest {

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

    private HttpServer servidor;
    private String base;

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
        servidor.createContext("/", troca -> {
            String query = troca.getRequestURI().getRawQuery();
            byte[] corpo = "<html><body>ok</body></html>".getBytes(StandardCharsets.UTF_8);
            // /ir manda o visitante para o url; valor que não é endereço ("b") cai na página.
            String url = query == null || !query.startsWith("url=") ? ""
                    : URLDecoder.decode(query.substring(4), StandardCharsets.UTF_8);
            if ("/ir".equals(troca.getRequestURI().getPath()) && url.contains("/")) {
                troca.getResponseHeaders().set("Location", url);
                troca.sendResponseHeaders(302, -1);
            } else {
                troca.getResponseHeaders().set("Content-Type", "text/html");
                troca.sendResponseHeaders(200, corpo.length);
                troca.getResponseBody().write(corpo);
            }
            troca.close();
        });
        servidor.start();
        base = "http://127.0.0.1:" + servidor.getAddress().getPort();
    }

    @AfterEach
    void limpa() {
        servidor.stop(0);
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private void esperaOpenRedirectESemSsrf(String pagina) {
        ScanResult r = orchestrator.execute(base + pagina, true, null, true);

        assertEquals("OK", r.getModuleStatus().get(ScanCheck.OPEN_REDIRECT.name()));
        assertEquals(List.of("url"),
                r.getOpenRedirectFindings().stream().map(OpenRedirectFinding::getParameter).toList());
        assertEquals(List.of(), r.getSsrfFindings());
        assertTrue(r.getScore().getIssues().stream()
                .anyMatch(i -> "OPEN_REDIRECT".equals(i.getId()) && "HIGH".equals(i.getSeverity())));
        assertTrue(r.getScore().getIssues().stream().noneMatch(i -> "SSRF".equals(i.getId())));
    }

    @Test
    @DisplayName("a página pedida abre normalmente")
    void paginaQueAbre() {
        esperaOpenRedirectESemSsrf("/ir?url=b");
    }

    @Test
    @DisplayName("a página pedida já redireciona, e o scan termina em outra")
    void paginaQueJaRedireciona() {
        esperaOpenRedirectESemSsrf("/ir?url=/inicio");
    }
}
