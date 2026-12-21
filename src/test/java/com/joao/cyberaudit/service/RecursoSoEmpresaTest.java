package com.joao.cyberaudit.service;

import com.joao.cyberaudit.controller.AccountController;
import com.joao.cyberaudit.dto.BrandingDto;
import com.joao.cyberaudit.dto.SubdomainInfo;
import com.joao.cyberaudit.model.Account;
import com.joao.cyberaudit.model.AccountType;
import com.joao.cyberaudit.model.AppUser;
import com.joao.cyberaudit.model.Domain;
import com.joao.cyberaudit.model.Plan;
import com.joao.cyberaudit.model.Role;
import com.joao.cyberaudit.repository.AccountRepository;
import com.joao.cyberaudit.repository.DomainRepository;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Marca do relatório e busca de subdomínios são só de conta Empresa (BUG-29, cyberaudit-qa).
 *
 * A regra liberava também qualquer OWNER ou ADMIN. Como todo cadastro sai OWNER da própria
 * conta, a conta individual, até FREE, passava sempre. O papel só decide dentro da Empresa.
 */
class RecursoSoEmpresaTest {

    private static final String MARCA = "ACMECORP SECURITY";

    private final AccountRepository accounts = mock(AccountRepository.class);
    private final AccountController controller = new AccountController(accounts);

    private final DomainRepository domains = mock(DomainRepository.class);
    private final SubdomainEnumerationService busca = mock(SubdomainEnumerationService.class);
    private final DomainService domainService =
            new DomainService(domains, mock(DomainProtectionService.class), busca);

    private static AppUser usuario(AccountType tipo, Plan plano, Role papel) {
        Account conta = Account.builder().id(UUID.randomUUID()).type(tipo).plan(plano).build();
        return AppUser.builder().id(UUID.randomUUID()).email("cliente@example.com")
                .role(papel).account(conta).build();
    }

    private static BrandingDto marca() {
        return new BrandingDto(null, "#112233", MARCA);
    }

    private static String recusa(Executable acao) {
        var erro = assertThrows(ResponseStatusException.class, acao);
        assertEquals(HttpStatus.FORBIDDEN, erro.getStatusCode());
        return erro.getReason();
    }

    private Domain dominioVerificado(AppUser dono) {
        Domain d = Domain.builder().id(UUID.randomUUID()).account(dono.getAccount()).host("meu-site.com")
                .verified(true).createdAt(LocalDateTime.now()).build();
        when(domains.findById(d.getId())).thenReturn(Optional.of(d));
        return d;
    }

    // ── Marca do relatório ───────────────────────────────────────────────────

    @ParameterizedTest(name = "plano {0}")
    @EnumSource(Plan.class)
    @DisplayName("dono de conta individual não lê nem grava a marca, em nenhum plano")
    void individualNaoTemMarca(Plan plano) {
        AppUser dono = usuario(AccountType.INDIVIDUAL, plano, Role.OWNER);

        assertEquals("Branding disponível apenas para contas Empresa.",
                recusa(() -> controller.saveBranding(marca(), dono)));
        recusa(() -> controller.getBranding(dono));

        verify(accounts, never()).save(any());
        assertNull(dono.getAccount().getBrandReportName());
    }

    @ParameterizedTest(name = "papel {0}")
    @EnumSource(value = Role.class, names = {"OWNER", "ADMIN"})
    @DisplayName("Empresa: OWNER e ADMIN gravam a marca")
    void empresaGravaMarca(Role papel) {
        AppUser user = usuario(AccountType.COMPANY, Plan.ENTERPRISE, papel);

        controller.saveBranding(marca(), user);

        verify(accounts).save(user.getAccount());
        assertEquals(MARCA, controller.getBranding(user).getBrandReportName());
    }

    @Test
    @DisplayName("Empresa: o membro comum lê a marca, mas não grava")
    void membroSoLe() {
        AppUser membro = usuario(AccountType.COMPANY, Plan.ENTERPRISE, Role.FREE_EMPLOYEE);

        assertEquals("Apenas OWNER e ADMIN podem alterar o branding.",
                recusa(() -> controller.saveBranding(marca(), membro)));
        assertNull(controller.getBranding(membro).getBrandReportName());
    }

    // ── Marca no PDF ─────────────────────────────────────────────────────────

    private static String textoDoPdf(AccountType tipo) throws Exception {
        Account conta = Account.builder().type(tipo).brandColor("#112233").brandReportName(MARCA).build();
        byte[] pdf = new PdfReportService().generatePdf(Cenarios.completo(), "", conta);
        try (PDDocument doc = PDDocument.load(pdf)) {
            return new PDFTextStripper().getText(doc);
        }
    }

    @Test
    @DisplayName("marca gravada antes numa conta individual não sai no PDF")
    void marcaAntigaDeIndividualNaoVale() throws Exception {
        String texto = textoDoPdf(AccountType.INDIVIDUAL);

        assertFalse(texto.contains(MARCA), texto);
        assertTrue(texto.contains("CYBERAUDIT"), texto);
    }

    @Test
    @DisplayName("a marca da Empresa sai no PDF")
    void marcaDaEmpresaNoPdf() throws Exception {
        assertTrue(textoDoPdf(AccountType.COMPANY).contains(MARCA));
    }

    // ── Busca de subdomínios ─────────────────────────────────────────────────

    @ParameterizedTest(name = "plano {0}")
    @EnumSource(Plan.class)
    @DisplayName("dono de conta individual não busca subdomínios, nem com o domínio verificado")
    void individualNaoBuscaSubdominios(Plan plano) {
        AppUser dono = usuario(AccountType.INDIVIDUAL, plano, Role.OWNER);
        Domain dominio = dominioVerificado(dono);

        recusa(() -> domainService.enumerate(dominio.getId(), dono));

        verifyNoInteractions(busca);
    }

    @ParameterizedTest(name = "papel {0}")
    @EnumSource(Role.class)
    @DisplayName("Empresa: qualquer membro busca subdomínios do domínio verificado")
    void empresaBuscaSubdominios(Role papel) {
        AppUser user = usuario(AccountType.COMPANY, Plan.ENTERPRISE, papel);
        Domain dominio = dominioVerificado(user);
        List<SubdomainInfo> achados = List.of();
        when(busca.enumerate("meu-site.com")).thenReturn(achados);

        assertSame(achados, domainService.enumerate(dominio.getId(), user));
    }
}
