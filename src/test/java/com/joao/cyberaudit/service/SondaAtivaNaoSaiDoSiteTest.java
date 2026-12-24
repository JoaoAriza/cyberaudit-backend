package com.joao.cyberaudit.service;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Function;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * Nenhuma sonda do scan ativo segue um redirecionamento para outro site.
 *
 * Regressão do BUG-40 (cyberaudit-qa). A posse é provada para um domínio. Quatro sondas
 * seguiam o {@code Location} para onde ele apontasse e levavam a carga junto. O scan
 * inteiro está em {@link PosseNoEnderecoDeChegadaIntegrationTest}.
 */
class SondaAtivaNaoSaiDoSiteTest {

    private static final MessageCatalog CATALOGO = catalogoReal();

    enum Sonda {
        OPEN_REDIRECT(url -> new OpenRedirectService().scan(url, url)),
        SENSITIVE_FILES(url -> new SensitiveFileService().scan(url)),
        CRLF(url -> new CrlfService(CATALOGO).scan(url)),
        PATH_TRAVERSAL(url -> new PathTraversalService().scan(url)),
        SSRF(url -> new SsrfService().scan(url)),
        REFLECTED_XSS(url -> new XssProbeService().reflectedMarkerAppears(url)),
        DB_ERROR(url -> new ErrorDisclosureService().detectsDbErrorLeakage(url)),
        WAF(url -> new WafDetectionService(CATALOGO).scan(url)),
        CORS(url -> new CorsAnalyzerService(new HttpFetchService(new FormSurfaceService()), CATALOGO).analyze(url));

        private final Consumer<String> roda;
        Sonda(Consumer<String> roda) { this.roda = roda; }
    }

    private HttpServer pedido;
    private HttpServer outro;
    private final List<String> chegouNoPedido = new CopyOnWriteArrayList<>();
    private final List<String> chegouNoOutro = new CopyOnWriteArrayList<>();
    private volatile Function<HttpExchange, String> location;

    @BeforeEach
    void sobe() throws IOException {
        for (String nome : List.of("meusite.test", "www.meusite.test", "sitealheio.test")) {
            ScanDnsPinRegistry.pin(nome, List.of(InetAddress.getByAddress(nome, new byte[]{127, 0, 0, 1})));
        }
        SsrfGuard.setTestAllowlist(Set.of("meusite.test", "www.meusite.test", "sitealheio.test"));

        outro = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        outro.createContext("/", troca -> {
            chegouNoOutro.add(troca.getRequestURI().toString());
            repete(troca);
        });
        outro.start();

        pedido = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        pedido.createContext("/", troca -> {
            chegouNoPedido.add(troca.getRequestURI().toString());
            String destino = location.apply(troca);
            if (destino == null) {
                repete(troca);
                return;
            }
            troca.getResponseHeaders().set("Location", destino);
            // O corpo do redirecionamento também repete a carga: o navegador não o mostra.
            responde(troca, 302, corpo(troca));
        });
        pedido.start();
    }

    @AfterEach
    void derruba() {
        pedido.stop(0);
        outro.stop(0);
        SsrfGuard.setTestAllowlist(Set.of());
    }

    /** Página que escreve de volta, sem escapar, o que recebeu: XSS refletido. */
    private static void repete(HttpExchange troca) throws IOException {
        responde(troca, 200, corpo(troca));
    }

    private static byte[] corpo(HttpExchange troca) {
        String query = String.valueOf(troca.getRequestURI().getRawQuery());
        return ("<p>" + URLDecoder.decode(query, StandardCharsets.UTF_8) + "</p>").getBytes(StandardCharsets.UTF_8);
    }

    private static void responde(HttpExchange troca, int status, byte[] corpo) throws IOException {
        troca.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        troca.sendResponseHeaders(status, corpo.length);
        troca.getResponseBody().write(corpo);
        troca.close();
    }

    private static MessageCatalog catalogoReal() {
        var source = new ResourceBundleMessageSource();
        source.setBasename("messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        return new MessageCatalog(source);
    }

    private String url(String host, HttpServer servidor, String caminho) {
        return "http://" + host + ":" + servidor.getAddress().getPort() + caminho;
    }

    private Boolean xss() {
        return new XssProbeService().reflectedMarkerAppears(url("meusite.test", pedido, "/?file=a&url=b"));
    }

    @ParameterizedTest
    @EnumSource(Sonda.class)
    @DisplayName("o site redireciona tudo para outro: o outro não recebe nada")
    void naoSegueParaOutroSite(Sonda sonda) {
        location = troca -> url("sitealheio.test", outro, troca.getRequestURI().toString());

        sonda.roda.accept(url("meusite.test", pedido, "/?file=a&url=b"));

        assertFalse(chegouNoPedido.isEmpty(), sonda + " não mandou pedido nenhum");
        assertEquals(List.of(), chegouNoOutro);
    }

    @Test
    @DisplayName("a carga repetida no corpo do redirecionamento não é XSS")
    void corpoDoRedirecionamentoNaoEXss() {
        location = troca -> url("sitealheio.test", outro, "/");
        assertEquals(Boolean.FALSE, xss());
    }

    @Test
    @DisplayName("dentro do mesmo site a sonda continua seguindo")
    void segueNoMesmoSite() {
        location = troca -> troca.getRequestURI().getPath().equals("/")
                ? "/busca?" + troca.getRequestURI().getRawQuery() : null;
        assertEquals(Boolean.TRUE, xss());
    }

    @Test
    @DisplayName("com e sem www é o mesmo site: a sonda segue")
    void segueParaOWww() {
        location = troca -> url("www.meusite.test", outro, "/?" + troca.getRequestURI().getRawQuery());
        assertEquals(Boolean.TRUE, xss());
    }
}
