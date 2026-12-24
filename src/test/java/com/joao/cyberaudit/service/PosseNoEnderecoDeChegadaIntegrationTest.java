package com.joao.cyberaudit.service;

import com.joao.cyberaudit.controller.GlobalExceptionHandler;
import com.joao.cyberaudit.exception.DomainBlockedException;
import com.joao.cyberaudit.exception.OwnershipNotVerifiedException;
import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.model.AccountType;
import com.joao.cyberaudit.model.AppUser;
import com.joao.cyberaudit.model.CertTransparencyResult;
import com.joao.cyberaudit.model.Plan;
import com.joao.cyberaudit.model.Role;
import com.joao.cyberaudit.model.SSLInfo;
import com.joao.cyberaudit.model.ScanResult;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * O scan ativo só ataca host com a posse provada, também depois de um redirecionamento.
 *
 * Regressão do BUG-40 (cyberaudit-qa). A posse era conferida no endereço pedido, e os
 * módulos ativos rodavam no de chegada: quem provava um domínio e o redirecionava para o
 * site de outra pessoa atacava o site dela pela plataforma.
 *
 * Os nomes de domínio são fixados em 127.0.0.1, sem DNS, e o alvo são dois servidores
 * locais. Os módulos que falam com a internet ou varrem portas são mocks.
 */
@SpringBootTest
@ActiveProfiles("test")
class PosseNoEnderecoDeChegadaIntegrationTest {

    /** Com os parâmetros que as sondas de path traversal, SSRF, XSS e banco procuram. */
    private static final String PAGINA = "/?file=a&url=b";

    /** Trechos que só aparecem em pedido do scan ativo. O passivo pede {@code /.env}, mas não {@code /.env.local}. */
    private static final List<String> ATAQUES =
            List.of(".env.local", "passwd", "169.254", "script", "cyberaudit", "%27", "redirect=", "Origin=");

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

    private final ExecutorService threads = Executors.newCachedThreadPool();
    private final Set<String> nomes = new HashSet<>();

    /** Servidor do domínio pedido: redireciona os pedidos escolhidos para o de chegada. */
    private HttpServer pedido;
    private volatile Predicate<HttpExchange> redireciona = troca -> true;
    private volatile String hostDeChegada;

    /** Servidor de chegada: responde 200 e guarda o que recebeu. */
    private HttpServer chegada;
    private final List<String> recebidos = new CopyOnWriteArrayList<>();

    @BeforeEach
    void prepara() throws IOException {
        when(sslService.checkSSL(anyString()))
                .thenReturn(new SSLInfo(true, false, null, 0, "handshake falhou (mock do teste)"));
        when(cveCorrelationService.correlacionar(any()))
                .thenReturn(new CVECorrelationService.Correlacao(List.of(), true));
        when(certTransparencyService.scan(anyString(), any()))
                .thenReturn(CertTransparencyResult.builder().build());
        when(scanHistoryService.findLastResult(anyString(), anyString(), anyBoolean(), any()))
                .thenReturn(Optional.empty());

        chegada = sobe(troca -> {
            String origem = troca.getRequestHeaders().getFirst("Origin");
            recebidos.add(troca.getRequestURI() + (origem == null ? "" : " Origin=" + origem));
            return null;
        });
        pedido = sobe(troca -> redireciona.test(troca)
                ? "http://" + hostDeChegada + ":" + chegada.getAddress().getPort() + troca.getRequestURI()
                : null);
    }

    private interface Destino { String para(HttpExchange troca); }

    /** 302 para o destino, ou 200 sem corpo quando ele é {@code null}. */
    private HttpServer sobe(Destino destino) throws IOException {
        HttpServer servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.setExecutor(threads);
        servidor.createContext("/", troca -> {
            String location = destino.para(troca);
            if (location != null) troca.getResponseHeaders().set("Location", location);
            troca.sendResponseHeaders(location != null ? 302 : 200, -1);
            troca.close();
        });
        servidor.start();
        return servidor;
    }

    @AfterEach
    void limpa() {
        pedido.stop(0);
        chegada.stop(0);
        threads.shutdownNow();
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private void aponta(String nome) throws UnknownHostException {
        nomes.add(nome.toLowerCase(Locale.ROOT));
        SsrfGuard.setTestAllowlist(nomes);
        ScanDnsPinRegistry.pin(nome, List.of(InetAddress.getByAddress(nome, new byte[]{127, 0, 0, 1})));
    }

    private ScanResult scan(boolean ativo, String hostPedido, String chegaEm) throws UnknownHostException {
        return scan(ativo, hostPedido, chegaEm, null);
    }

    private ScanResult scan(boolean ativo, String hostPedido, String chegaEm, AppUser user)
            throws UnknownHostException {
        aponta(hostPedido);
        aponta(chegaEm);
        hostDeChegada = chegaEm;
        return orchestrator.execute(
                "http://" + hostPedido + ":" + pedido.getAddress().getPort() + PAGINA, ativo, user, true);
    }

    private void posseProvadaEm(String... hosts) {
        when(domainProtectionService.isOwnershipVerified(anyString(), any()))
                .thenAnswer(chamada -> List.of(hosts).contains(chamada.<String>getArgument(0)));
    }

    private List<String> ataquesRecebidos() {
        return recebidos.stream().filter(p -> ATAQUES.stream().anyMatch(p::contains)).toList();
    }

    @Test
    @DisplayName("a posse é conferida na conta de quem pediu, no endereço pedido e no de chegada (BUG-42)")
    void confereNaContaDeQuemPediu() throws UnknownHostException {
        Account conta = Account.builder().id(UUID.randomUUID()).type(AccountType.INDIVIDUAL).plan(Plan.PRO).build();
        AppUser user  = AppUser.builder().id(UUID.randomUUID()).email("dono-posse@example.com").name("Dono")
                .role(Role.OWNER).account(conta).build();
        when(domainProtectionService.isOwnershipVerified(anyString(), same(conta))).thenReturn(true);

        scan(true, "meusite.test", "app.meusite.test", user);

        verify(domainProtectionService).isOwnershipVerified("meusite.test", conta);
        verify(domainProtectionService).isOwnershipVerified("app.meusite.test", conta);
        assertFalse(ataquesRecebidos().isEmpty());
    }

    // ── Outro domínio na chegada ─────────────────────────────────────────────

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
            "meusite.test,       sitealheio.test",
            "meusite.test,       www.sitealheio.test",
            "www.meusite.test,   sitealheio.test",
            "meusite.test,       app.meusite.test",
            "app.meusite.test,   meusite.test",
            "meusite.test,       wwwmeusite.test",
    })
    @DisplayName("o endereço de chegada é de outro host, sem posse: recusa e não ataca")
    void chegadaSemPosse(String hostPedido, String chegaEm) {
        posseProvadaEm(hostPedido);

        OwnershipNotVerifiedException recusa = assertThrows(OwnershipNotVerifiedException.class,
                () -> scan(true, hostPedido, chegaEm));

        assertEquals(chegaEm, recusa.getHost(), "o host a provar é o de chegada");
        assertTrue(recusa.getMessage().contains(chegaEm), recusa.getMessage());
        assertFalse(recebidos.isEmpty(), "o scan deveria ter chegado no outro host pela visita normal");
        assertEquals(List.of(), ataquesRecebidos());
    }

    @Test
    @DisplayName("o endereço de chegada também tem a posse provada: o scan ativo roda nele")
    void chegadaComPosse() throws Exception {
        posseProvadaEm("meusite.test", "app.meusite.test");
        scan(true, "meusite.test", "app.meusite.test");
        assertFalse(ataquesRecebidos().isEmpty());
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({
            "meusite.test,     www.meusite.test",
            "www.meusite.test, meusite.test",
            "MeuSite.test,     www.meusite.test",
    })
    @DisplayName("com e sem www é o mesmo domínio: uma prova basta")
    void parComESemWww(String hostPedido, String chegaEm) throws Exception {
        posseProvadaEm(hostPedido);
        scan(true, hostPedido, chegaEm);
        assertFalse(ataquesRecebidos().isEmpty());
    }

    @Test
    @DisplayName("a visita normal abre, e só as sondas são redirecionadas: nenhuma chega no outro site")
    void soAsSondasSaoRedirecionadas() throws Exception {
        posseProvadaEm("meusite.test");
        redireciona = troca -> !PAGINA.equals(troca.getRequestURI().toString())
                || troca.getRequestHeaders().containsKey("Origin");

        scan(true, "meusite.test", "sitealheio.test");

        assertEquals(List.of(), ataquesRecebidos());
    }

    // ── O que continua igual ─────────────────────────────────────────────────

    @Test
    @DisplayName("sem posse no domínio pedido, a recusa fala do domínio pedido")
    void pedidoSemPosse() {
        posseProvadaEm("sitealheio.test");
        OwnershipNotVerifiedException recusa = assertThrows(OwnershipNotVerifiedException.class,
                () -> scan(true, "meusite.test", "sitealheio.test"));
        assertEquals("meusite.test", recusa.getHost());
    }

    @Test
    @DisplayName("o scan passivo não exige posse em lugar nenhum")
    void passivoNaoExigePosse() throws Exception {
        posseProvadaEm();
        scan(false, "meusite.test", "sitealheio.test");
        assertEquals(List.of(), ataquesRecebidos());
    }

    // ── Infraestrutura de quem nos hospeda ───────────────────────────────────

    @ParameterizedTest(name = "ativo={0}")
    @CsvSource({"true", "false"})
    @DisplayName("um redirecionamento para o Render também é recusado")
    void chegadaNoProvedor(boolean ativo) {
        posseProvadaEm("meusite.test", "painel.render.com");
        assertThrows(DomainBlockedException.class, () -> scan(ativo, "meusite.test", "painel.render.com"));
    }

    // ── A resposta da API ────────────────────────────────────────────────────

    @Test
    @DisplayName("a recusa diz qual host falta provar")
    void respostaTrazOHost() {
        var corpo = new GlobalExceptionHandler()
                .handleOwnership(new OwnershipNotVerifiedException(null, "sitealheio.test", "sem posse")).getBody();
        assertEquals("OWNERSHIP_REQUIRED", corpo.get("error"));
        assertEquals("sitealheio.test", corpo.get("host"));
    }
}
