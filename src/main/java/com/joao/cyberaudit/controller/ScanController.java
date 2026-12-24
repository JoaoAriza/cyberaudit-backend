package com.joao.cyberaudit.controller;

import com.joao.cyberaudit.model.AppUser;
import com.joao.cyberaudit.model.AsyncScanStatus;
import com.joao.cyberaudit.model.ScanResult;
import com.joao.cyberaudit.service.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.Map;

@RestController
@RequestMapping("/scan")
public class ScanController {

    private final ScanOrchestrator        scanOrchestrator;
    private final AsyncScanService        asyncScanService;
    private final ReportService           reportService;
    private final PdfReportService        pdfReportService;
    private final DomainProtectionService domainProtectionService;
    private final PlanLimitService        planLimitService;
    private final ScanLimitsService       scanLimits;
    private final ScanEntitlementService  scanEntitlement;
    private final ClientIpResolver        clientIpResolver;
    private final UserTimeZoneService     userTimeZone;

    public ScanController(
            ScanOrchestrator scanOrchestrator,
            AsyncScanService asyncScanService,
            ReportService reportService,
            PdfReportService pdfReportService,
            DomainProtectionService domainProtectionService,
            PlanLimitService planLimitService,
            ScanLimitsService scanLimits,
            ScanEntitlementService scanEntitlement,
            ClientIpResolver clientIpResolver,
            UserTimeZoneService userTimeZone) {
        this.scanOrchestrator        = scanOrchestrator;
        this.asyncScanService        = asyncScanService;
        this.reportService           = reportService;
        this.pdfReportService        = pdfReportService;
        this.domainProtectionService = domainProtectionService;
        this.planLimitService        = planLimitService;
        this.scanLimits              = scanLimits;
        this.scanEntitlement         = scanEntitlement;
        this.clientIpResolver        = clientIpResolver;
        this.userTimeZone            = userTimeZone;
    }

    // ── Scan síncrono ─────────────────────────────────────────────────────────

    @GetMapping
    public ScanResult scan(@RequestParam String url,
                           @RequestParam(defaultValue = "false") boolean active,
                           HttpServletRequest request) {
        AppUser currentUser = getCurrentUser();
        scanLimits.checkBeforeScan(url, active, currentUser, request);
        return scanEntitlement.applyEntitlement(
                scanOrchestrator.execute(url, active, currentUser, false), currentUser);
    }

    // ── Relatório texto ───────────────────────────────────────────────────────

    @GetMapping(value = "/report", produces = "text/plain; charset=UTF-8")
    public String scanReport(@RequestParam String url,
                             @RequestParam(defaultValue = "false") boolean active,
                             HttpServletRequest request) {
        AppUser currentUser = getCurrentUser();
        // Mesmas travas do GET /scan: este endpoint dispara um scan completo e é
        // público — sem isso era o caminho para scan ativo anônimo e ilimitado.
        scanLimits.checkBeforeScan(url, active, currentUser, request);
        return reportService.generateReport(scanEntitlement.applyEntitlement(
                scanOrchestrator.execute(url, active, currentUser, false), currentUser),
                userTimeZone.zonaDe(currentUser));
    }

    // ── Relatório PDF — via scanId (sem re-scan, resultado já em memória) ───────

    @GetMapping(value = "/report/pdf/{scanId}", produces = "application/pdf")
    public ResponseEntity<byte[]> scanReportPdfByScanId(@PathVariable String scanId,
                                                         HttpServletRequest request) {
        AppUser currentUser = getCurrentUser();
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    "Geração de PDF requer autenticação. Faça login para continuar.");
        }

        // Só o autor do scan exporta o PDF dele — o scanId é um UUID, não uma credencial.
        AsyncScanStatus status = asyncScanService.getStatusFor(scanId,
                AsyncScanService.ownerKey(currentUser, clientIpResolver.resolve(request)));
        if (status == null || status.getResult() == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,
                    "Resultado de scan não encontrado. Realize um novo scan antes de exportar o PDF.");
        }

        ScanResult result = status.getResult();
        // A trava de plano depende do host, então só dá para conferir depois de
        // saber qual scan é. O status guardado já vem com o gating de detalhe.
        planLimitService.checkPdfExport(currentUser, result.getUrl());
        byte[] pdf = pdfReportService.generatePdf(
                result, reportService.generateReport(result, userTimeZone.zonaDe(currentUser)),
                currentUser.getAccount(), userTimeZone.zonaDe(currentUser));

        String filename = "cyberaudit-" + (result.getUrl() != null
                ? result.getUrl().replaceAll("[^a-zA-Z0-9]", "-") : "report") + ".pdf";

        return ResponseEntity.ok()
                .header("Content-Disposition", "attachment; filename=\"" + filename + "\"")
                .header("Content-Type", "application/pdf")
                .body(pdf);
    }

    // ── Relatório PDF — re-scan completo (fallback) ────────────────────────────

    @GetMapping(value = "/report/pdf", produces = "application/pdf")
    public byte[] scanReportPdf(@RequestParam String url,
                                @RequestParam(defaultValue = "false") boolean active,
                                HttpServletRequest request) {
        AppUser currentUser = getCurrentUser();
        if (currentUser == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED,
                    "Geração de PDF requer autenticação. Faça login para continuar.");
        }
        planLimitService.checkPdfExport(currentUser, url);
        // Re-scan completo: consome limite diário como qualquer outro scan.
        scanLimits.checkBeforeScan(url, active, currentUser, request);
        // Caminho de re-scan: o resultado sai cru do orchestrator, ao contrário do
        // PDF por scanId, que lê o status já travado pelo AsyncScanService. Sem isto
        // o PDF virava a porta dos fundos para o detalhe que a tela esconde.
        ScanResult result = scanEntitlement.applyEntitlement(
                scanOrchestrator.execute(url, active, currentUser, false), currentUser);
        return pdfReportService.generatePdf(
                result, reportService.generateReport(result, userTimeZone.zonaDe(currentUser)),
                currentUser.getAccount(), userTimeZone.zonaDe(currentUser));
    }

    // ── Scan assíncrono ───────────────────────────────────────────────────────

    @PostMapping("/async")
    public ResponseEntity<Map<String, String>> submitAsync(
            @RequestParam String url,
            @RequestParam(defaultValue = "false") boolean active,
            @RequestParam(defaultValue = "false") boolean refresh,
            @RequestParam(defaultValue = "false") boolean notify,
            HttpServletRequest request) {

        AppUser currentUser = getCurrentUser();
        scanLimits.checkBeforeScan(url, active, currentUser, request);
        // Recusa aqui, na submissão: o scan roda em thread assíncrona e uma falha
        // lá vira scan perdido em vez de mensagem na tela.
        if (notify) planLimitService.checkEmailNotify(currentUser, url);

        String scanId = asyncScanService.submit(url, active, currentUser, refresh, notify,
                AsyncScanService.ownerKey(currentUser, clientIpResolver.resolve(request)));
        return ResponseEntity.accepted().body(Map.of("scanId", scanId));
    }

    /**
     * Endpoint público: o scanId sozinho não autoriza nada, então o resultado só
     * volta para quem submeteu (usuário autenticado ou mesmo IP, para guest).
     */
    @GetMapping("/async/{scanId}")
    public ResponseEntity<AsyncScanStatus> getAsyncStatus(@PathVariable String scanId,
                                                          HttpServletRequest request) {
        AsyncScanStatus status = asyncScanService.getStatusFor(scanId,
                AsyncScanService.ownerKey(getCurrentUser(), clientIpResolver.resolve(request)));
        if (status == null) return ResponseEntity.notFound().build();
        return ResponseEntity.ok(status);
    }

    // ── Verificação de propriedade ────────────────────────────────────────────

    @GetMapping("/verify-token")
    public ResponseEntity<Map<String, String>> verifyToken(@RequestParam String host) {
        SsrfGuard.validateHost(host);
        AppUser user = getCurrentUser();
        if (user == null || user.getAccount() == null) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Usuário sem conta associada.");
        }
        String token = domainProtectionService.generateVerificationToken(host, user.getAccount());
        return ResponseEntity.ok(Map.of(
                "host",         host,
                "token",        token,
                "instructions", "Crie o arquivo /.well-known/cyberaudit.txt com o conteúdo acima",
                "verifyUrl",    "https://" + host + "/.well-known/cyberaudit.txt"
        ));
    }

    /**
     * Faz requisição de saída para o host informado: passa pelo SsrfGuard antes e consome
     * rate-limit como qualquer endpoint que gera tráfego externo. A rota é pública, mas a
     * prova é da conta (BUG-42): visitante recebe false, sem requisição.
     */
    @GetMapping("/verify-check")
    public ResponseEntity<Map<String, Object>> verifyCheck(@RequestParam String host,
                                                           HttpServletRequest request) {
        AppUser user = getCurrentUser();
        scanLimits.checkRateLimit(request, user);
        SsrfGuard.validateHost(host);
        boolean verified = domainProtectionService.isOwnershipVerified(host, user != null ? user.getAccount() : null);
        return ResponseEntity.ok(Map.of(
                "host",     host,
                "verified", verified,
                "message",  verified
                        ? "Verificação OK. Scan ativo liberado."
                        : "Arquivo não encontrado ou token inválido."
        ));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    // Travas antes de escanear: ScanLimitsService (o gate de CI usa as mesmas).

    private AppUser getCurrentUser() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth == null || !auth.isAuthenticated()
                || auth.getPrincipal() instanceof String) {
            return null;
        }
        return (AppUser) auth.getPrincipal();
    }
}