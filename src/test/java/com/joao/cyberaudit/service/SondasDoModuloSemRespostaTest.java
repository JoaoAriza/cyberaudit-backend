package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.ApiDocsExposureFinding;
import com.joao.cyberaudit.model.CorsResult;
import com.joao.cyberaudit.model.WafDetectionResult;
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
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sonda de módulo que não teve resposta não é "nada encontrado".
 *
 * Regressão do BUG-25 (cyberaudit-qa), continuação do BUG-23 ({@link SondaSemRespostaTest}).
 * Cada módulo devolvia o mesmo valor para "respondeu e não tem nada" e para "não
 * respondeu". A regra é a do {@link Sondagem}: nada achado e algum pedido sem resposta dá
 * {@code null}, "não verificado".
 *
 * O alvo é um servidor HTTP em 127.0.0.1, liberado no SsrfGuard só durante o teste.
 * Quase todos os testes derrubam a conexão: para a sonda é o mesmo caminho do timeout, e
 * não custa a espera. O {@link #lentoDeVerdade} espera o limite real da sonda.
 */
class SondasDoModuloSemRespostaTest {

    /** Página com os parâmetros que as sondas de path traversal e SSRF procuram. */
    private static final String PAGINA = "/?file=a&url=b";
    private static final String OPENAPI =
            "{\"openapi\":\"3.0.1\",\"info\":{\"title\":\"qa\"},\"paths\":{\"/x\":{}}}";

    private static final MessageCatalog CATALOGO = catalogoReal();

    /** Cada módulo, reduzido ao que o scan precisa saber dele: {@code null} = sem veredito. */
    enum Modulo {
        API_DOCS(url -> new ApiDocsExposureService(CATALOGO).scan(url)),
        HTTP_METHODS(url -> new HttpMethodService(CATALOGO).scan(url)),
        DIRECTORY_LISTING(url -> new DirectoryListingService().scan(url)),
        SOURCE_MAPS(url -> new SourceMapService(CATALOGO).scan(url)),
        GRAPHQL(url -> new GraphQlIntrospectionService(CATALOGO).scan(url)),
        HOST_HEADER(url -> new HostHeaderService(CATALOGO).scan(url)),
        SENSITIVE_FILES(url -> new SensitiveFileService().scan(url)),
        OPEN_REDIRECT(url -> new OpenRedirectService().scan(url, true)),
        CRLF(url -> new CrlfService(CATALOGO).scan(url)),
        PATH_TRAVERSAL(url -> new PathTraversalService().scan(url)),
        SSRF(url -> new SsrfService().scan(url)),
        REFLECTED_XSS(url -> new XssProbeService().reflectedMarkerAppears(url)),
        DB_ERROR(url -> new ErrorDisclosureService().detectsDbErrorLeakage(url)),
        WAF(url -> new WafDetectionService(CATALOGO).scan(url)),
        CORS(url -> {
            CorsResult r = cors().analyze(url);
            return r.isTested() ? r : null;
        });

        private final Function<String, Object> scan;
        Modulo(Function<String, Object> scan) { this.scan = scan; }
        Object scan(String url) { return scan.apply(url); }
    }

    private interface Resposta { void responde(HttpExchange troca) throws Exception; }

    private final CountDownLatch fimDoTeste = new CountDownLatch(1);
    private final ExecutorService threads = Executors.newCachedThreadPool();

    /** O que o alvo faz com cada pedido. O padrão é 404 para tudo. */
    private volatile BiFunction<String, String, Resposta> alvo = (metodo, uri) -> texto(404, "nao existe");
    private HttpServer servidor;
    private String base;

    @BeforeEach
    void sobeAlvo() throws IOException {
        SsrfGuard.setTestAllowlist(Set.of("127.0.0.1"));
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.setExecutor(threads);
        servidor.createContext("/", troca -> {
            try {
                alvo.apply(troca.getRequestMethod(), troca.getRequestURI().toString()).responde(troca);
            } catch (Exception e) {
                throw new IOException(e);
            } finally {
                troca.close();
            }
        });
        servidor.start();
        base = "http://127.0.0.1:" + servidor.getAddress().getPort();
    }

    @AfterEach
    void derrubaAlvo() {
        fimDoTeste.countDown();
        servidor.stop(0);
        threads.shutdownNow();
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private static MessageCatalog catalogoReal() {
        var source = new ResourceBundleMessageSource();
        source.setBasename("messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        return new MessageCatalog(source);
    }

    private static CorsAnalyzerService cors() {
        return new CorsAnalyzerService(new HttpFetchService(new FormSurfaceService()), CATALOGO);
    }

    private static Resposta texto(int status, String corpo) {
        return corpo(status, "text/plain; charset=utf-8", corpo);
    }

    private static Resposta corpo(int status, String tipo, String corpo) {
        return troca -> {
            byte[] bytes = corpo.getBytes(StandardCharsets.UTF_8);
            troca.getResponseHeaders().set("Content-Type", tipo);
            troca.sendResponseHeaders(status, bytes.length);
            troca.getResponseBody().write(bytes);
        };
    }

    private static Resposta redireciona(String destino) {
        return troca -> {
            troca.getResponseHeaders().set("Location", destino);
            troca.sendResponseHeaders(302, -1);
        };
    }

    /** Fecha a conexão sem mandar nada. */
    private static Resposta derruba() {
        return troca -> { };
    }

    /** 404 para tudo, menos para os pedidos escolhidos, que caem sem resposta. */
    private void derrubaSo(Predicate<String> pedido) {
        alvo = (metodo, uri) -> pedido.test(metodo + " " + uri) ? derruba() : texto(404, "nao existe");
    }

    // ── A regra, em todo módulo ─────────────────────────────────────────────

    @ParameterizedTest
    @EnumSource(Modulo.class)
    @DisplayName("nenhum pedido teve resposta: sem veredito")
    void semResposta(Modulo modulo) {
        alvo = (metodo, uri) -> derruba();
        assertNull(modulo.scan(base + PAGINA), modulo + " afirmou 'nada encontrado' sem resposta nenhuma");
    }

    @ParameterizedTest
    @EnumSource(Modulo.class)
    @DisplayName("controle: tudo respondeu 404, e o módulo tem veredito")
    void tudoRespondeu(Modulo modulo) {
        // Cobre também o pedido que nem sai: dois payloads de path traversal (barra
        // invertida) não formam URL, e o header Host é recusado pelo HttpClient aqui no
        // teste. Se contassem como "sem resposta", estes módulos nunca teriam veredito.
        assertNotNull(modulo.scan(base + PAGINA), modulo + " ficou sem veredito com tudo respondendo");
    }

    // ── Documentação de API: o caso reproduzido ─────────────────────────────

    @Test
    @DisplayName("um caminho sem resposta entre 19 já tira o veredito")
    void umCaminhoSemResposta() {
        derrubaSo(pedido -> pedido.endsWith("/v3/api-docs"));
        assertNull(new ApiDocsExposureService(CATALOGO).scan(base));
    }

    @Test
    @DisplayName("achado em um caminho vale, mesmo com outro sem resposta")
    void achadoValeMesmoIncompleto() {
        alvo = (metodo, uri) -> switch (uri) {
            case "/v3/api-docs"  -> corpo(200, "application/json", OPENAPI);
            case "/openapi.json" -> derruba();
            default              -> texto(404, "nao existe");
        };
        List<ApiDocsExposureFinding> achados = new ApiDocsExposureService(CATALOGO).scan(base);
        assertNotNull(achados, "o achado não pode sumir porque outro caminho caiu");
        assertEquals(List.of("/v3/api-docs"), achados.stream().map(ApiDocsExposureFinding::getPath).toList());
    }

    @Test
    @DisplayName("documentação que demora mais que o limite da sonda: sem veredito")
    void lentoDeVerdade() {
        alvo = (metodo, uri) -> "/v3/api-docs".equals(uri)
                ? troca -> fimDoTeste.await()
                : texto(404, "nao existe");
        assertNull(new ApiDocsExposureService(CATALOGO).scan(base));
    }

    @Test
    @DisplayName("redirect que o SsrfGuard recusa é resposta do alvo, não falta dela")
    void redirectRecusadoEhResposta() {
        alvo = (metodo, uri) -> redireciona("http://169.254.169.254/latest/meta-data/");

        assertEquals(List.of(), new ApiDocsExposureService(CATALOGO).scan(base));
        assertEquals(Boolean.FALSE, new XssProbeService().reflectedMarkerAppears(base + PAGINA));
        assertTrue(cors().analyze(base + PAGINA).isTested());
    }

    // ── Métodos HTTP: o controle não conta ──────────────────────────────────

    @Test
    @DisplayName("métodos: um dos três sem resposta tira o veredito")
    void metodoSemResposta() {
        derrubaSo(pedido -> pedido.startsWith("PUT "));
        assertNull(new HttpMethodService(CATALOGO).scan(base + "/"));
    }

    @Test
    @DisplayName("métodos: só o método de controle sem resposta não tira o veredito")
    void controleSemResposta() {
        derrubaSo(pedido -> pedido.startsWith(HttpMethodService.CONTROL_METHOD + " "));
        assertEquals(List.of(), new HttpMethodService(CATALOGO).scan(base + "/"),
                "PUT, DELETE e TRACE foram recusados: não há o que o controle confirmar");
    }

    // ── WAF e CORS: resultado que não é lista ───────────────────────────────

    @Test
    @DisplayName("WAF: payload malicioso sem resposta não é 'nenhum WAF detectado'")
    void wafDerrubaOPayload() {
        derrubaSo(pedido -> pedido.contains("script"));
        assertNull(new WafDetectionService(CATALOGO).scan(base + "/"));
    }

    @Test
    @DisplayName("WAF: identificado pelo header vale, mesmo com o payload sem resposta")
    void wafPeloHeader() {
        alvo = (metodo, uri) -> uri.contains("script") ? derruba() : troca -> {
            troca.getResponseHeaders().set("CF-RAY", "8a1-GRU");
            troca.sendResponseHeaders(200, -1);
        };
        WafDetectionResult waf = new WafDetectionService(CATALOGO).scan(base + "/");
        assertNotNull(waf);
        assertTrue(waf.isDetected());
    }

    @Test
    @DisplayName("CORS: sem resposta é 'não testado'; problema achado em um dos pedidos vale")
    void corsSemResposta() {
        alvo = (metodo, uri) -> troca -> {
            if (!"null".equals(troca.getRequestHeaders().getFirst("Origin"))) return;   // derruba
            troca.getResponseHeaders().set("Access-Control-Allow-Origin", "null");
            troca.sendResponseHeaders(200, -1);
        };
        CorsResult comProblema = cors().analyze(base + "/");
        assertTrue(comProblema.isTested());
        assertTrue(comProblema.isNullOriginAccepted());

        alvo = (metodo, uri) -> troca -> {
            if ("null".equals(troca.getRequestHeaders().getFirst("Origin"))) return;    // derruba
            troca.sendResponseHeaders(200, -1);
        };
        assertFalse(cors().analyze(base + "/").isTested(),
                "a origem null não foi testada, e o laudo dizia 'sem CORS headers, padrão seguro'");
    }
}
