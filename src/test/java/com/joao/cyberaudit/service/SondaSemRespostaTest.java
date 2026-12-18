package com.joao.cyberaudit.service;

import com.joao.cyberaudit.service.RobotsTxtService.RobotsTxtResult;
import com.joao.cyberaudit.service.SecurityTxtService.SecurityTxtResult;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Sonda que não teve resposta não é o mesmo que arquivo ausente.
 *
 * Regressão do BUG-23 (cyberaudit-qa). Um security.txt ou robots.txt que demorasse mais
 * que o limite da sonda saía do laudo como "ausente", e um caminho do Disallow que
 * demorasse saía como "não existe". As sondas devolviam o mesmo valor para o 404 e para
 * a exceção.
 *
 * O alvo é um servidor HTTP em 127.0.0.1, liberado no SsrfGuard só durante o teste.
 * Quase todos os testes derrubam a conexão sem responder: para a sonda é o mesmo
 * caminho do timeout, e não custa a espera. O {@link #lentoDeVerdade} espera o limite
 * real das duas sondas.
 */
class SondaSemRespostaTest {

    private static final String CONTATO = "Contact: mailto:security@exemplo.test\n";
    private static final String ROBOTS_ADMIN = "User-agent: *\nDisallow: /admin/\n";

    /** O que um caminho faz. Caminho sem entrada no mapa responde 404. */
    private interface Resposta { void responde(HttpExchange troca) throws Exception; }

    private final Map<String, Resposta> respostas = new ConcurrentHashMap<>();
    private final CountDownLatch fimDoTeste = new CountDownLatch(1);
    private final ExecutorService threads = Executors.newCachedThreadPool();

    private final RobotsTxtService robots = new RobotsTxtService();
    private final SecurityTxtService securityTxt = new SecurityTxtService();

    private HttpServer servidor;
    private String alvo;

    @BeforeEach
    void sobeAlvo() throws IOException {
        SsrfGuard.setTestAllowlist(Set.of("127.0.0.1"));
        servidor = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        servidor.setExecutor(threads);
        servidor.createContext("/", troca -> {
            try {
                respostas.getOrDefault(troca.getRequestURI().getPath(), texto(404, "nao existe")).responde(troca);
            } catch (Exception e) {
                throw new IOException(e);
            } finally {
                troca.close();
            }
        });
        servidor.start();
        alvo = "http://127.0.0.1:" + servidor.getAddress().getPort() + "/";
    }

    @AfterEach
    void derrubaAlvo() {
        fimDoTeste.countDown();
        servidor.stop(0);
        threads.shutdownNow();
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private static Resposta texto(int status, String corpo) {
        return troca -> {
            byte[] bytes = corpo.getBytes(StandardCharsets.UTF_8);
            troca.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            troca.sendResponseHeaders(status, bytes.length);
            troca.getResponseBody().write(bytes);
        };
    }

    /** Fecha a conexão sem mandar nada. */
    private static Resposta derruba() {
        return troca -> { };
    }

    /** Segura a conexão aberta até o teste acabar: quem desiste é a sonda. */
    private Resposta lenta() {
        return troca -> fimDoTeste.await();
    }

    // ── security.txt ────────────────────────────────────────────────────────

    @Test
    @DisplayName("security.txt: nenhum dos dois endereços respondeu, não há veredito")
    void securityTxtSemResposta() {
        respostas.put("/.well-known/security.txt", derruba());
        respostas.put("/security.txt", derruba());
        assertNull(securityTxt.check(alvo));
    }

    @Test
    @DisplayName("security.txt: basta um endereço sem resposta para não poder dizer 'ausente'")
    void securityTxtUmSemResposta() {
        respostas.put("/.well-known/security.txt", derruba());
        assertNull(securityTxt.check(alvo), "o .well-known caiu e o outro deu 404");

        respostas.clear();
        respostas.put("/security.txt", derruba());
        assertNull(securityTxt.check(alvo), "o .well-known deu 404 e o outro caiu");
    }

    @Test
    @DisplayName("security.txt: achado em um endereço vale, mesmo com o outro sem resposta")
    void securityTxtAchadoNoSegundo() {
        respostas.put("/.well-known/security.txt", derruba());
        respostas.put("/security.txt", texto(200, CONTATO));

        SecurityTxtResult resultado = securityTxt.check(alvo);
        assertNotNull(resultado);
        assertTrue(resultado.found());
        assertEquals("mailto:security@exemplo.test", resultado.contact());
    }

    @Test
    @DisplayName("controle: dois 404 continuam sendo 'ausente'")
    void securityTxtAusente() {
        SecurityTxtResult resultado = securityTxt.check(alvo);
        assertNotNull(resultado, "404 é resposta: o arquivo não existe");
        assertFalse(resultado.found());
    }

    // ── robots.txt ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("robots.txt sem resposta não tem veredito")
    void robotsSemResposta() {
        respostas.put("/robots.txt", derruba());
        assertNull(robots.check(alvo));
    }

    @Test
    @DisplayName("robots.txt veio, mas o único caminho sensível não respondeu: sem veredito")
    void robotsComCaminhoSemResposta() {
        respostas.put("/robots.txt", texto(200, ROBOTS_ADMIN));
        respostas.put("/admin/", derruba());
        assertNull(robots.check(alvo), "antes saía 'presente, sem exposições'");
    }

    @Test
    @DisplayName("caminho confirmado fica no resultado, marcado como incompleto")
    void robotsParcial() {
        respostas.put("/robots.txt", texto(200, ROBOTS_ADMIN + "Disallow: /backup/\n"));
        respostas.put("/admin/", texto(403, "area protegida"));
        respostas.put("/backup/", derruba());

        RobotsTxtResult resultado = robots.check(alvo);
        assertNotNull(resultado);
        assertTrue(resultado.present());
        assertEquals(List.of("/admin/"), resultado.sensitivePaths());
        assertFalse(resultado.completo());
    }

    @Test
    @DisplayName("controle: robots.txt com 404 é ausente, e o completo tem os caminhos confirmados")
    void robotsComResposta() {
        RobotsTxtResult ausente = robots.check(alvo);
        assertNotNull(ausente, "404 é resposta: o arquivo não existe");
        assertFalse(ausente.present());
        assertTrue(ausente.completo());

        respostas.put("/robots.txt", texto(200, ROBOTS_ADMIN + "Disallow: /backup/\n"));
        respostas.put("/admin/", texto(403, "area protegida"));
        RobotsTxtResult completo = robots.check(alvo);
        assertNotNull(completo);
        assertEquals(List.of("/admin/"), completo.sensitivePaths(), "o /backup/ deu 404");
        assertTrue(completo.completo());
    }

    @Test
    @DisplayName("controle: robots.txt sem caminho sensível é completo e presente")
    void robotsSemCaminhoSensivel() {
        respostas.put("/robots.txt", texto(200, "User-agent: *\nDisallow: /carrinho/\n"));
        RobotsTxtResult resultado = robots.check(alvo);
        assertNotNull(resultado);
        assertTrue(resultado.present());
        assertTrue(resultado.completo());
        assertEquals(List.of(), resultado.sensitivePaths());
    }

    // ── O defeito como foi relatado ─────────────────────────────────────────

    @Test
    @DisplayName("arquivo que demora mais que o limite da sonda: sem veredito nas duas")
    void lentoDeVerdade() {
        respostas.put("/.well-known/security.txt", lenta());
        respostas.put("/robots.txt", lenta());

        var doSecurityTxt = CompletableFuture.supplyAsync(() -> securityTxt.check(alvo) == null, threads);
        var doRobots      = CompletableFuture.supplyAsync(() -> robots.check(alvo) == null, threads);

        assertTrue(doSecurityTxt.join(), "security.txt lento saiu como resposta");
        assertTrue(doRobots.join(), "robots.txt lento saiu como resposta");
    }
}
