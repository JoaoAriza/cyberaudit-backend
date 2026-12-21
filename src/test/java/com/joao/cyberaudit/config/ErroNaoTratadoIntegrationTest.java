package com.joao.cyberaudit.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.model.AccountType;
import com.joao.cyberaudit.model.AppUser;
import com.joao.cyberaudit.model.Plan;
import com.joao.cyberaudit.model.Role;
import com.joao.cyberaudit.repository.AccountRepository;
import com.joao.cyberaudit.repository.AppUserRepository;
import com.joao.cyberaudit.security.JwtUtil;
import com.joao.cyberaudit.security.UserDetailsServiceImpl;
import com.joao.cyberaudit.service.DomainService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.LocalDateTime;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

/**
 * Erro do pedido ou do servidor sai com o status verdadeiro (BUG-28, cyberaudit-qa).
 *
 * Antes, todo erro sem tratador virava 401 "Autenticação necessária", mesmo com a sessão
 * válida, e o Frontend deslogava o usuário.
 *
 * Sobe o servidor de verdade de propósito: quem despacha o erro para {@code /error} é o
 * Tomcat. O MockMvc não faz esse despacho, e com ele este bug não aparece.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class ErroNaoTratadoIntegrationTest {

    private static final String ID = "00000000-0000-0000-0000-000000000000";

    @LocalServerPort private int porta;
    @Autowired private JwtUtil jwtUtil;
    @Autowired private AppUserRepository userRepository;
    @Autowired private AccountRepository accountRepository;
    @MockitoSpyBean private UserDetailsServiceImpl userDetailsService;
    /**
     * Um serviço sem tarefa agendada, de propósito. O ScheduledScanService tem uma que roda
     * na partida: se ela o usa enquanto o teste o simula, o Mockito perde a simulação.
     */
    @MockitoSpyBean private DomainService domainService;

    private final HttpClient http = HttpClient.newHttpClient();

    private AppUser novoUsuario(Role papel) {
        Account account = accountRepository.save(Account.builder()
                .type(AccountType.COMPANY)
                .plan(Plan.ENTERPRISE)
                .displayName("Conta BUG-28")
                .createdAt(LocalDateTime.now())
                .build());
        return userRepository.save(AppUser.builder()
                .name("Cliente BUG-28")
                .email("erro-" + UUID.randomUUID() + "@example.com")
                .passwordHash("$2a$04$naoImportaParaEsteTeste000000000000000000000000000000")
                .role(papel)
                .active(true)
                .createdAt(LocalDateTime.now())
                .account(account)
                .build());
    }

    private String sessao(Role papel) {
        return jwtUtil.generateToken(novoUsuario(papel));
    }

    /** {@code cabecalhos} em pares nome, valor. Sem token, vai como visitante. */
    private HttpResponse<String> pede(String metodo, String caminho, String token, String corpo,
                                      String... cabecalhos) throws Exception {
        HttpRequest.Builder req = HttpRequest.newBuilder(URI.create("http://localhost:" + porta + caminho))
                .method(metodo, corpo == null ? HttpRequest.BodyPublishers.noBody()
                                              : HttpRequest.BodyPublishers.ofString(corpo));
        if (token != null) req.header("Authorization", "Bearer " + token);
        if (cabecalhos.length > 0) req.headers(cabecalhos);
        return http.send(req.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode corpoDe(HttpResponse<String> r) throws Exception {
        return new ObjectMapper().readTree(r.body());
    }

    // ── Com sessão válida: o erro de verdade ─────────────────────────────────

    @ParameterizedTest(name = "{0} {1} → {4}")
    @DisplayName("com sessão, cada erro do pedido sai com o seu status")
    @CsvSource(delimiter = '|', nullValues = "-", value = {
            "DELETE | /scheduled-scans/" + ID + "              | -                                     | -                | 404 | Agendamento não encontrado.",
            "PATCH  | /scheduled-scans/" + ID + "/toggle       | -                                     | -                | 404 | Agendamento não encontrado.",
            "POST   | /scheduled-scans                         | {\"host\":\"a.test\",\"frequency\":\"X\"} | application/json | 400 | Frequência inválida. Use DAILY ou WEEKLY.",
            "POST   | /scheduled-scans                         | {\"host\":\"a.test\"}                 | application/json | 400 | Frequência inválida. Use DAILY ou WEEKLY.",
            "POST   | /domains                                 | {\"host\":                            | application/json | 400 | Pedido inválido. Confira os dados enviados.",
            "DELETE | /domains/abc                             | -                                     | -                | 400 | Pedido inválido. Confira os dados enviados.",
            "GET    | /scan                                    | -                                     | -                | 400 | Pedido inválido. Confira os dados enviados.",
            "GET    | //domains                                | -                                     | -                | 400 | Pedido inválido. Confira os dados enviados.",
            "GET    | /admin/audit-logs?page=-1                | -                                     | -                | 400 | Página inválida.",
            "GET    | /admin/audit-logs?size=0                 | -                                     | -                | 400 | Página inválida.",
            "GET    | /admin/audit-logs?from=abc               | -                                     | -                | 400 | Data inválida. Use o formato AAAA-MM-DD.",
            "GET    | /admin/report/executive-pdf?to=abc       | -                                     | -                | 400 | Data inválida. Use o formato AAAA-MM-DD.",
            "GET    | /history/a.test?from=abc&to=abc          | -                                     | -                | 400 | Data inválida. Use o formato AAAA-MM-DD.",
            "GET    | /nao-existe                              | -                                     | -                | 404 | Recurso não encontrado.",
            "PUT    | /domains                                 | {}                                    | application/json | 405 | Método não permitido neste endereço.",
            "POST   | /domains                                 | x                                     | text/plain       | 415 | Formato não suportado. Envie e aceite application/json.",
    })
    void erroDoPedidoComSessao(String metodo, String caminho, String corpo, String tipo,
                               int status, String mensagem) throws Exception {
        String token = sessao(Role.OWNER);
        HttpResponse<String> r = tipo == null
                ? pede(metodo, caminho, token, corpo)
                : pede(metodo, caminho, token, corpo, "Content-Type", tipo);

        assertEquals(status, r.statusCode(), r.body());
        assertEquals(mensagem, corpoDe(r).path("message").asText());
        assertEquals(200, pede("GET", "/auth/me", token, null).statusCode(), "a sessão segue válida");
    }

    @Test
    @DisplayName("quem não tem o papel recebe 403, não 401")
    void semPapelRecebe403() throws Exception {
        HttpResponse<String> r = pede("GET", "/admin/users", sessao(Role.FREE_EMPLOYEE), null);

        assertEquals(403, r.statusCode());
        assertEquals("403 FORBIDDEN", corpoDe(r).path("error").asText());
    }

    @Test
    @DisplayName("hora fora de 0 a 23 é ajustada no próximo scan também, não só no campo gravado")
    void horaForaDaFaixaNaoQuebra() throws Exception {
        HttpResponse<String> r = pede("POST", "/scheduled-scans", sessao(Role.OWNER),
                "{\"host\":\"hora.test\",\"frequency\":\"DAILY\",\"preferredHour\":99}",
                "Content-Type", "application/json");

        assertEquals(201, r.statusCode(), r.body());
        assertEquals(23, corpoDe(r).path("preferredHour").asInt());
    }

    @Test
    @DisplayName("pedido que só aceita PDF ou XML recebe o motivo em JSON")
    void acceptSemJsonAindaRecebeOMotivo() throws Exception {
        String token = sessao(Role.OWNER);

        HttpResponse<String> pdf = pede("GET", "/scan/report/pdf/" + ID, token, null, "Accept", "application/pdf");
        assertEquals(404, pdf.statusCode());
        assertEquals("404 NOT_FOUND", corpoDe(pdf).path("error").asText());

        assertEquals(406, pede("GET", "/domains", token, null, "Accept", "application/xml").statusCode());
    }

    // ── Erro do servidor ─────────────────────────────────────────────────────

    @Test
    @DisplayName("exceção inesperada: 500 neutro, no idioma de quem pediu, sem o detalhe interno")
    void erroInesperadoNaoVazaDetalhe() throws Exception {
        doThrow(new IllegalStateException("detalhe-interno")).when(domainService).list(any());

        HttpResponse<String> r = pede("GET", "/domains", sessao(Role.OWNER), null,
                "Accept-Language", "en", "Origin", "http://localhost:5173");

        assertEquals(500, r.statusCode());
        assertEquals("Internal error. Please try again in a moment.", corpoDe(r).path("message").asText());
        assertFalse(r.body().contains("detalhe-interno"));
        // Sem este cabeçalho o navegador esconde a resposta, e a tela só vê "Network Error".
        assertEquals("http://localhost:5173",
                r.headers().firstValue("Access-Control-Allow-Origin").orElse(null));
    }

    @Test
    @DisplayName("banco fora do ar ao ler a sessão é 500, não sessão expirada")
    void bancoForaDoArNaoDesloga() throws Exception {
        String token = sessao(Role.OWNER);
        doThrow(new DataAccessResourceFailureException("banco fora"))
                .when(userDetailsService).loadUserByUsername(any());

        assertEquals(500, pede("GET", "/domains", token, null).statusCode());
    }

    // ── O que continua 401 ───────────────────────────────────────────────────

    @ParameterizedTest(name = "{0} {1}")
    @DisplayName("sem sessão, rota fechada e rota que não existe respondem o mesmo 401")
    @CsvSource({"DELETE,/scheduled-scans/" + ID, "PUT,/domains", "GET,/admin/users", "GET,/nao-existe", "GET,/error"})
    void semSessaoContinua401(String metodo, String caminho) throws Exception {
        HttpResponse<String> r = pede(metodo, caminho, null, null);

        assertEquals(401, r.statusCode());
        assertEquals("{\"error\":\"Autenticação necessária.\"}", r.body());
    }

    @Test
    @DisplayName("token de conta apagada continua 401")
    void contaApagadaContinua401() throws Exception {
        AppUser user = novoUsuario(Role.OWNER);
        String token = jwtUtil.generateToken(user);
        userRepository.delete(user);

        assertEquals(401, pede("GET", "/domains", token, null).statusCode());
    }

    @Test
    @DisplayName("rota pública sem sessão: JSON quebrado no login é 400")
    void loginComJsonQuebrado() throws Exception {
        assertEquals(400, pede("POST", "/auth/login", null, "{\"email\":",
                "Content-Type", "application/json").statusCode());
    }
}
