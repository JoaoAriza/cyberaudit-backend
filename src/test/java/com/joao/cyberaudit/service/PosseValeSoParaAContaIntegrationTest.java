package com.joao.cyberaudit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.model.AccountType;
import com.joao.cyberaudit.model.AppUser;
import com.joao.cyberaudit.model.Domain;
import com.joao.cyberaudit.model.Plan;
import com.joao.cyberaudit.model.Role;
import com.joao.cyberaudit.repository.AccountRepository;
import com.joao.cyberaudit.repository.AppUserRepository;
import com.joao.cyberaudit.repository.DomainRepository;
import com.joao.cyberaudit.security.JwtUtil;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * O arquivo de posse prova o domínio só para a conta que o publicou (BUG-42, cyberaudit-qa).
 *
 * O código do arquivo dependia só do host. Como o arquivo precisa ficar no ar para o scan
 * ativo funcionar, qualquer outra conta paga cadastrava o domínio do cliente, passava na
 * verificação sem publicar nada e atacava o site dele.
 *
 * Só a leitura do arquivo é simulada ({@link #publicados}): rotas, contas, banco e
 * conferência são os de verdade. O {@code .test} não existe no DNS: entra na lista de teste do
 * SsrfGuard, e nenhum teste conecta nele.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class PosseValeSoParaAContaIntegrationTest {

    private static final String HOST = "meusite.test";

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private JwtUtil jwtUtil;
    @Autowired private AppUserRepository userRepository;
    @Autowired private AccountRepository accountRepository;
    @Autowired private DomainRepository domainRepository;

    @MockitoSpyBean private DomainProtectionService protection;

    /** Conteúdo do arquivo no ar, por host. */
    private final Map<String, String> publicados = new ConcurrentHashMap<>();

    private AppUser cliente;
    private AppUser outraConta;

    @BeforeEach
    void prepara() {
        doAnswer(chamada -> publicados.get(chamada.<String>getArgument(0)))
                .when(protection).arquivoPublicado(anyString());
        SsrfGuard.setTestAllowlist(Set.of(HOST));
        cliente    = novoDono();
        outraConta = novoDono();
    }

    @AfterEach
    void limpa() {
        SsrfGuard.setTestAllowlist(Set.of());
    }

    private AppUser novoDono() {
        Account account = accountRepository.save(Account.builder()
                .type(AccountType.INDIVIDUAL).plan(Plan.PRO)
                .displayName("Conta PRO").createdAt(LocalDateTime.now()).build());
        return userRepository.save(AppUser.builder()
                .name("Cliente").email("posse-" + UUID.randomUUID() + "@example.com")
                .passwordHash("$2a$04$naoImportaParaEsteTeste000000000000000000000000000000")
                .role(Role.OWNER).active(true).createdAt(LocalDateTime.now())
                .account(account).build());
    }

    private MockHttpServletRequestBuilder como(AppUser user, MockHttpServletRequestBuilder req) {
        return req.header("Authorization", "Bearer " + jwtUtil.generateToken(user));
    }

    private JsonNode corpo(MockHttpServletRequestBuilder req, int esperado) throws Exception {
        return json.readTree(mvc.perform(req).andExpect(status().is(esperado))
                .andReturn().getResponse().getContentAsString());
    }

    private JsonNode cadastra(AppUser user) throws Exception {
        return corpo(como(user, post("/domains").contentType(MediaType.APPLICATION_JSON)
                .content("{\"host\":\"" + HOST + "\"}")), 201);
    }

    private void verifica(AppUser user, JsonNode dominio, int esperado) throws Exception {
        mvc.perform(como(user, post("/domains/" + dominio.get("id").asText() + "/verify")))
                .andExpect(status().is(esperado));
    }

    private boolean confere(AppUser user) throws Exception {
        return corpo(como(user, get("/scan/verify-check").param("host", HOST)), 200).get("verified").asBoolean();
    }

    /** Domínio verificado antes da mudança: a linha não diz de que código veio a prova. */
    private Domain verificadoAntes(AppUser user, String host) {
        return domainRepository.save(Domain.builder().account(user.getAccount()).host(host)
                .verified(true).verifiedAt(LocalDateTime.now().minusDays(30))
                .createdAt(LocalDateTime.now().minusDays(30)).build());
    }

    // ── O erro ───────────────────────────────────────────────────────────────

    @Test
    @DisplayName("o arquivo de um cliente não verifica o domínio na conta de outro")
    void arquivoDeOutraConta() throws Exception {
        JsonNode doCliente = cadastra(cliente);
        publicados.put(HOST, doCliente.get("verificationToken").asText());
        verifica(cliente, doCliente, 200);

        JsonNode daOutra = cadastra(outraConta);
        assertNotEquals(doCliente.get("verificationToken").asText(), daOutra.get("verificationToken").asText());
        verifica(outraConta, daOutra, 417);

        assertFalse(domainRepository.existsByAccountAndHostAndVerifiedTrue(outraConta.getAccount(), HOST));
        assertTrue(confere(cliente));
        assertFalse(confere(outraConta));
    }

    @Test
    @DisplayName("a conferência do scan ativo também é por conta, mesmo com o domínio já verificado nas duas")
    void scanAtivoConfereAConta() throws Exception {
        publicados.put(HOST, cadastra(cliente).get("verificationToken").asText());
        verificadoAntes(outraConta, HOST);

        assertTrue(protection.isOwnershipVerified(HOST, cliente.getAccount()));
        assertFalse(protection.isOwnershipVerified(HOST, outraConta.getAccount()));
        assertFalse(protection.isOwnershipVerified(HOST, null));
    }

    @Test
    @DisplayName("quem publicou o arquivo antigo não libera cadastro novo de ninguém")
    void codigoAntigoNaoValeEmCadastroNovo() throws Exception {
        publicados.put(HOST, protection.codigoSemConta(HOST));

        verifica(outraConta, cadastra(outraConta), 417);
        assertFalse(confere(outraConta));
    }

    // ── O que continua valendo ───────────────────────────────────────────────

    @Test
    @DisplayName("/scan/verify-token mostra o mesmo código do cadastro da conta")
    void verifyTokenDaConta() throws Exception {
        String doCadastro = cadastra(cliente).get("verificationToken").asText();
        assertEquals(doCadastro, corpo(como(cliente, get("/scan/verify-token").param("host", HOST)), 200)
                .get("token").asText());
        assertNotEquals(doCadastro, corpo(como(outraConta, get("/scan/verify-token").param("host", HOST)), 200)
                .get("token").asText());
    }

    @Test
    @DisplayName("duas contas podem provar o mesmo domínio, cada uma com o próprio código")
    void cadaContaComOSeuCodigo() throws Exception {
        for (AppUser user : new AppUser[]{cliente, outraConta}) {
            JsonNode dominio = cadastra(user);
            publicados.put(HOST, dominio.get("verificationToken").asText());
            verifica(user, dominio, 200);
        }
    }

    @Test
    @DisplayName("visitante recebe false e nenhum pedido sai para o host")
    void visitanteNaoConfere() throws Exception {
        assertFalse(corpo(get("/scan/verify-check").param("host", HOST), 200).get("verified").asBoolean());
        verify(protection, never()).arquivoPublicado(any());
    }

    // ── Transição ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("domínio verificado antes da mudança continua valendo com o arquivo antigo no ar")
    void clienteDeHojeNaoCai() throws Exception {
        Domain antigo = verificadoAntes(cliente, HOST);
        publicados.put(HOST, protection.codigoSemConta(HOST));

        assertTrue(confere(cliente));
        assertTrue(protection.isOwnershipVerified(HOST, cliente.getAccount()));
        verifica(cliente, json.createObjectNode().put("id", antigo.getId().toString()), 200);
        assertTrue(confere(cliente), "verificar de novo com o arquivo antigo não encerra a transição");
    }

    @Test
    @DisplayName("o subdomínio liberado pelo domínio pai também continua, e a porta do cadastro não atrapalha")
    void subdominioEPorta() {
        verificadoAntes(cliente, "empresa.test:8443");
        for (String host : new String[]{"empresa.test", "api.empresa.test"}) {
            publicados.put(host, protection.codigoSemConta(host));
            assertTrue(protection.isOwnershipVerified(host, cliente.getAccount()), host);
            assertFalse(protection.isOwnershipVerified(host, outraConta.getAccount()), host);
        }
        publicados.put("outraempresa.test", protection.codigoSemConta("outraempresa.test"));
        assertFalse(protection.isOwnershipVerified("outraempresa.test", cliente.getAccount()));
    }

    @Test
    @DisplayName("depois de provar com o código novo, o antigo deixa de valer para a conta")
    void codigoNovoEncerraATransicao() throws Exception {
        Domain antigo = verificadoAntes(cliente, HOST);
        String novo = corpo(como(cliente, get("/domains")), 200).get(0).get("verificationToken").asText();
        publicados.put(HOST, novo);
        verifica(cliente, json.createObjectNode().put("id", antigo.getId().toString()), 200);
        assertTrue(confere(cliente));

        publicados.put(HOST, protection.codigoSemConta(HOST));
        assertFalse(confere(cliente));
    }
}
