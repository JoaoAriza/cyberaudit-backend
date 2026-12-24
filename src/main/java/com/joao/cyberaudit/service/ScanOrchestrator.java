package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.*;
import java.util.Collections;
import com.joao.cyberaudit.exception.DomainBlockedException;
import com.joao.cyberaudit.exception.OwnershipNotVerifiedException;
import com.joao.cyberaudit.util.IdiomaThreads;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.*;
import java.util.stream.Stream;

@Service
public class ScanOrchestrator {

    private final SSLService              sslService;
    private final TlsVersionService       tlsVersionService;
    private final HeaderService           headerService;
    private final ScoreService            scoreService;
    private final HttpFetchService        httpFetchService;
    private final ErrorDisclosureService  errorDisclosureService;
    private final PortScanService         portScanService;
    private final XssProbeService         xssProbeService;
    private final WafDetectionService     wafDetectionService;
    private final ScanCacheService        scanCacheService;
    private final CorsAnalyzerService     corsAnalyzerService;
    private final CookieSecurityService   cookieSecurityService;
    private final RobotsTxtService        robotsTxtService;
    private final DnsSecurityService      dnsSecurityService;
    private final ScanHistoryService      scanHistoryService;
    private final DomainProtectionService domainProtectionService;
    private final SensitiveFileService    sensitiveFileService;
    private final HttpMethodService       httpMethodService;
    private final SecurityTxtService      securityTxtService;
    private final OpenRedirectService     openRedirectService;
    private final DirectoryListingService directoryListingService;
    private final TechFingerprintService  techFingerprintService;
    private final CVECorrelationService   cveCorrelationService;
    private final ScanChangeDetector          scanChangeDetector;
    private final SubdomainTakeoverService      subdomainTakeoverService;
    private final CertTransparencyService        certTransparencyService;
    private final CrtShService                  crtShService;             // ← compartilhado
    private final ApiDocsExposureService         apiDocsExposureService;
    private final PathTraversalService           pathTraversalService;
    private final GraphQlIntrospectionService    graphQlIntrospectionService;
    private final JwtSecurityService             jwtSecurityService;
    private final ImpactLabelService             impactLabelService;
    private final SsrfService                    ssrfService;
    private final HostHeaderService              hostHeaderService;
    private final SourceMapService               sourceMapService;
    private final CrlfService                    crlfService;
    private final AuditService                   auditService;
    private final DegradationNotificationService degradationNotificationService;
    private final ComplianceMappingService        complianceMappingService;
    private final RelatedHostsHeaderService       relatedHostsHeaderService;
    private final ScanConcurrencyLimiter          concurrencyLimiter;
    private final PlatformStaffService            platformStaffService;
    private final HostingProviderPolicy           hostingProviderPolicy;
    private final MessageCatalog                  catalog;
    private final ScanTargetService               scanTarget;

    public ScanOrchestrator(
            SSLService sslService, TlsVersionService tlsVersionService,
            HeaderService headerService, ScoreService scoreService,
            HttpFetchService httpFetchService, ErrorDisclosureService errorDisclosureService,
            PortScanService portScanService, XssProbeService xssProbeService,
            WafDetectionService wafDetectionService, ScanCacheService scanCacheService,
            CorsAnalyzerService corsAnalyzerService, CookieSecurityService cookieSecurityService,
            RobotsTxtService robotsTxtService, DnsSecurityService dnsSecurityService,
            ScanHistoryService scanHistoryService, DomainProtectionService domainProtectionService,
            SensitiveFileService sensitiveFileService, HttpMethodService httpMethodService,
            SecurityTxtService securityTxtService, OpenRedirectService openRedirectService,
            DirectoryListingService directoryListingService,
            TechFingerprintService techFingerprintService,
            CVECorrelationService cveCorrelationService,
            ScanChangeDetector scanChangeDetector,
            SubdomainTakeoverService subdomainTakeoverService,
            CertTransparencyService certTransparencyService,
            CrtShService crtShService,                               // ← compartilhado
            ApiDocsExposureService apiDocsExposureService,
            PathTraversalService pathTraversalService,
            GraphQlIntrospectionService graphQlIntrospectionService,
            JwtSecurityService jwtSecurityService,
            ImpactLabelService impactLabelService,
            SsrfService ssrfService,
            HostHeaderService hostHeaderService,
            SourceMapService sourceMapService,
            CrlfService crlfService,
            AuditService auditService,
            DegradationNotificationService degradationNotificationService,
            ComplianceMappingService complianceMappingService,
            RelatedHostsHeaderService relatedHostsHeaderService,
            ScanConcurrencyLimiter concurrencyLimiter,
            PlatformStaffService platformStaffService,
            HostingProviderPolicy hostingProviderPolicy,
            MessageCatalog catalog,
            ScanTargetService scanTarget) {
        this.sslService              = sslService;
        this.tlsVersionService       = tlsVersionService;
        this.headerService           = headerService;
        this.scoreService            = scoreService;
        this.httpFetchService        = httpFetchService;
        this.errorDisclosureService  = errorDisclosureService;
        this.portScanService         = portScanService;
        this.xssProbeService         = xssProbeService;
        this.wafDetectionService     = wafDetectionService;
        this.scanCacheService        = scanCacheService;
        this.corsAnalyzerService     = corsAnalyzerService;
        this.cookieSecurityService   = cookieSecurityService;
        this.robotsTxtService        = robotsTxtService;
        this.dnsSecurityService      = dnsSecurityService;
        this.scanHistoryService      = scanHistoryService;
        this.domainProtectionService = domainProtectionService;
        this.sensitiveFileService    = sensitiveFileService;
        this.httpMethodService       = httpMethodService;
        this.securityTxtService      = securityTxtService;
        this.openRedirectService     = openRedirectService;
        this.directoryListingService = directoryListingService;
        this.techFingerprintService  = techFingerprintService;
        this.cveCorrelationService   = cveCorrelationService;
        this.scanChangeDetector         = scanChangeDetector;
        this.subdomainTakeoverService   = subdomainTakeoverService;
        this.certTransparencyService   = certTransparencyService;
        this.crtShService              = crtShService;            // ← compartilhado
        this.apiDocsExposureService    = apiDocsExposureService;
        this.pathTraversalService      = pathTraversalService;
        this.graphQlIntrospectionService = graphQlIntrospectionService;
        this.jwtSecurityService          = jwtSecurityService;
        this.impactLabelService          = impactLabelService;
        this.ssrfService                 = ssrfService;
        this.hostHeaderService           = hostHeaderService;
        this.sourceMapService            = sourceMapService;
        this.crlfService                        = crlfService;
        this.auditService                       = auditService;
        this.degradationNotificationService     = degradationNotificationService;
        this.complianceMappingService           = complianceMappingService;
        this.relatedHostsHeaderService          = relatedHostsHeaderService;
        this.concurrencyLimiter                 = concurrencyLimiter;
        this.platformStaffService               = platformStaffService;
        this.hostingProviderPolicy              = hostingProviderPolicy;
        this.catalog                            = catalog;
        this.scanTarget                         = scanTarget;
    }

    public ScanResult execute(String url, boolean active, AppUser currentUser, boolean refresh) {
        return execute(url, active, currentUser, refresh, ScanOrigin.MANUAL);
    }

    public ScanResult execute(String url, boolean active, AppUser currentUser, boolean refresh, ScanOrigin origin) {
        return execute(url, active, currentUser, refresh, origin, ScanProgress.desligado());
    }

    /**
     * Variante que reporta o andamento enquanto trabalha.
     *
     * O {@code progresso} é parâmetro, e não campo, porque este serviço é singleton
     * e atende vários scans ao mesmo tempo — um campo misturaria o progresso de
     * clientes diferentes. Quem não observa passa {@link ScanProgress#desligado()},
     * que é o que as três outras assinaturas fazem.
     */
    public ScanResult execute(String url, boolean active, AppUser currentUser, boolean refresh,
                              ScanOrigin origin, ScanProgress progresso) {
        String inputUrl = normalizeUrl(url);
        // Anti-SSRF: bloqueia alvos internos/privados antes de qualquer request
        // (cobre fetch, port scan e demais módulos, pois todos rodam dentro deste execute()).
        SsrfGuard.validate(inputUrl);

        // Infraestrutura de quem nos hospeda nunca é alvo legítimo — o suporte do
        // Render pediu explicitamente que o scanner não sonde os sistemas deles.
        recusaInfraestruturaDoProvedor(extractHostSafe(inputUrl));
        // Domínio que não resolve não tem o que auditar (BUG-16). Os endpoints já
        // recusam antes da cota (ScanLimitsService); isto cobre quem chama o motor
        // direto, como o agendador.
        scanTarget.exigeQueResolva(inputUrl);

        String cacheKey = buildCacheKey(inputUrl, active, currentUser);

        if (!refresh) {
            ScanResult cached = scanCacheService.get(cacheKey, ScanResult.class);
            if (cached != null) return cached;
        } else {
            scanCacheService.invalidate(cacheKey);
        }

        // Só o trabalho real ocupa slot — cache hit não entra na fila.
        final AppUser user = currentUser;
        return concurrencyLimiter.withSlot(
                () -> runScan(inputUrl, cacheKey, active, user, origin, progresso));
    }

    private ScanResult runScan(String inputUrl, String cacheKey, boolean active,
                               AppUser currentUser, ScanOrigin origin, ScanProgress progresso) {
        // Registra início do scan somente para usuários autenticados
        if (currentUser != null) {
            auditService.log(currentUser, AuditAction.SCAN_STARTED,
                    (active ? "active" : "passive") + " — " + inputUrl);
        }

        // ── Fase 1: infraestrutura — sequencial ───────────────────────────────
        String  httpsUrl      = toHttps(inputUrl);
        SSLInfo sslInfo       = sslService.checkSSL(httpsUrl);
        boolean supportsHttps = sslInfo.isHttps() && sslInfo.isValid();

        String     host       = extractHostSafe(httpsUrl);
        TlsDetails tlsDetails = (supportsHttps && host != null)
                ? tlsVersionService.inspect(host, 443)
                : new TlsDetails("N/A", "N/A", false, catalog.desc("TLS_UNAVAILABLE"));

        boolean redirectsToHttps = httpFetchService.traceRedirectToHttps(toHttp(inputUrl));

        String analysisUrl;
        if (supportsHttps)          analysisUrl = httpsUrl;
        else if (sslInfo.isHttps()) analysisUrl = toHttp(inputUrl);
        else                        analysisUrl = toHttp(inputUrl);

        // Primeira requisição ao alvo e a mais lenta a aparecer: marcada à mão porque
        // roda fora dos pools, e sem ela o feed ficaria vazio justamente no começo.
        progresso.registra(ScanCheck.HTTP_FETCH, ScanProgress.Estado.RODANDO);
        HttpFetchResult fetch = httpFetchService.fetchHeaders(analysisUrl);
        progresso.registra(ScanCheck.HTTP_FETCH,
                fetch.getError() != null ? ScanProgress.Estado.FALHOU : ScanProgress.Estado.OK);

        // Nada aceitou a conexão: não há o que auditar, então não sai laudo nem nota
        // (BUG-16). Antes o scan seguia, e um site fora do ar saía com 29/100 e 14
        // módulos "OK". Se a página analisada foi a do http, o https é conferido antes
        // de desistir: um site só com https (de certificado inválido, por exemplo)
        // responde lá e segue escaneado como antes.
        if (fetch.isSemConexao()
                && (analysisUrl.equals(httpsUrl) || httpFetchService.fetchHeaders(httpsUrl).isSemConexao())) {
            throw scanTarget.semResposta(host != null ? host : extractHostSafe(inputUrl));
        }

        Map<String, String> analyzedHeaders;
        boolean serverVersionExposed = false;
        if (fetch.getError() != null) {
            analyzedHeaders = Map.of("error", fetch.getError());
        } else {
            analyzedHeaders      = headerService.analyzeSecurityHeaders(fetch.getHeaders());
            serverVersionExposed = headerService.detectsServerVersionExposure(fetch.getHeaders());
        }

        String  target               = fetch.getFinalUrl() != null ? fetch.getFinalUrl() : analysisUrl;
        // Host de onde os headers vieram de fato (após redirects) — explicitado no resultado
        // para deixar claro "de qual host são estes headers" (vs. subdomínios de API).
        String  analyzedHost         = extractHostSafe(target);
        if (analyzedHost == null) analyzedHost = host;
        // De novo, agora com o host de chegada: os módulos rodam nele (BUG-40).
        recusaInfraestruturaDoProvedor(analyzedHost);
        boolean inputSurfaceDetected = errorDisclosureService.hasQueryParams(target);
        List<CookieFinding> cookieIssues = cookieSecurityService.analyze(fetch.getRawSetCookies());
        // JWT analysis: passivo, usa cookies ja obtidos — sem request adicional
        List<JwtSecurityFinding> jwtSecurity = jwtSecurityService.analyze(
                fetch.getRawSetCookies(), fetch.getHeaders());

        // ── Fase 1b: fingerprint + CVE (paralelo) ─────────────────────────────
        // Fábrica com idioma, e não Executors.newFixedThreadPool(n) puro: o texto
        // dos módulos é montado DENTRO destas threads, e o LocaleContextHolder é
        // ThreadLocal. Ver IdiomaThreads.
        ExecutorService fingerprintPool =
                Executors.newFixedThreadPool(2, IdiomaThreads.fabrica("scan-fingerprint"));

        var fingerprintFuture = CompletableFuture.supplyAsync(
                progresso.acompanha(ScanCheck.TECH_FINGERPRINT,
                        () -> techFingerprintService.fingerprint(target, analyzedHeaders, fetch.getRawSetCookies())),
                fingerprintPool).exceptionally(e -> null);

        // Encadeada, não paralela: `acompanha` embrulha o corpo porque quem chega
        // aqui é uma Function, e o que interessa marcar é a correlação em si.
        var cveFuture = fingerprintFuture.thenApplyAsync(
                fp -> progresso.acompanha(ScanCheck.CVE,
                        () -> fp != null ? cveCorrelationService.correlacionar(fp)
                                         : CVECorrelationService.Correlacao.semConsulta()).get(),
                fingerprintPool).exceptionally(e -> null);   // null = não verificado

        // ── Busca scan anterior ANTES de salvar (para change detection) ───────
        ScanResult previousScan = (host != null)
                // Mesmo caminho, não só mesmo host: comparar o /login com a home
                // gerava mudanças que eram só a diferença entre duas páginas.
                ? scanHistoryService.findLastResult(host, ScanHistoryService.caminhoDe(inputUrl), active,
                        currentUser != null ? currentUser.getAccount() : null).orElse(null)
                : null;

        // ── Fase 2: checks passivos — PARALELOS ───────────────────────────────
        ExecutorService passivePool =
                Executors.newFixedThreadPool(8, IdiomaThreads.fabrica("scan-passivo"));
        // Status por módulo — distingue "verificado" de "não concluído" (ver moduleState).
        Map<String, String> moduleStatus = new LinkedHashMap<>();
        // Fetch principal já rodou na fase 1: erro aqui = headers não verificados (vide ScoreService).
        moduleStatus.put(ScanCheck.HTTP_FETCH.name(), fetch.getError() != null ? "ERROR" : "OK");
        try {
            var robotsFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.ROBOTS,
                                    () -> robotsTxtService.check(target)), passivePool)
                    .exceptionally(e -> null);   // null = não verificado, ver getNow abaixo
            var secTxtFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.SECURITY_TXT,
                                    () -> securityTxtService.check(target)), passivePool)
                    .exceptionally(e -> null);
            var dnsFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.DNS_EMAIL,
                                    () -> dnsSecurityService.scan(host)), passivePool)
                    .exceptionally(e -> null);
            var methodsFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.HTTP_METHODS,
                                    () -> httpMethodService.scan(target)), passivePool)
                    .exceptionally(e -> null);
            var dirListFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.DIRECTORY_LISTING,
                                    () -> directoryListingService.scan(target)), passivePool)
                    .exceptionally(e -> null);

            var takeoverFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.SUBDOMAIN_TAKEOVER,
                                    () -> subdomainTakeoverService.scan(target)), passivePool)
                    .exceptionally(e -> List.of());
            var sourceMapFuture = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.SOURCE_MAPS,
                            () -> sourceMapService.scan(target)), passivePool).exceptionally(e -> null);
            var hostHeaderFuture = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.HOST_HEADER,
                            () -> hostHeaderService.scan(target)), passivePool).exceptionally(e -> null);
            var apiDocsFuture  = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.API_DOCS,
                                    () -> apiDocsExposureService.scan(target)), passivePool)
                    .exceptionally(e -> null);
            var graphQlFuture  = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.GRAPHQL,
                                    () -> graphQlIntrospectionService.scan(target)), passivePool)
                    .exceptionally(e -> null);
            var relatedHostsFuture = CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.RELATED_HOSTS,
                                    () -> relatedHostsHeaderService.analyze(host)), passivePool)
                    .exceptionally(e -> List.<RelatedHostHeaders>of());

            // CT encadeado após DNS para garantir que recebe o resultado correto
            var certTransFuture = dnsFuture
                    .thenApplyAsync(
                            dnsResult -> progresso.acompanha(ScanCheck.CERT_TRANSPARENCY,
                                    () -> certTransparencyService.scan(host, dnsResult)).get(),
                            passivePool)
                    .exceptionally(e -> null);

            try {
                CompletableFuture.allOf(
                        robotsFuture, secTxtFuture, dnsFuture, methodsFuture, dirListFuture,
                        hostHeaderFuture, sourceMapFuture,
                        takeoverFuture, certTransFuture, cveFuture, apiDocsFuture, graphQlFuture,
                        relatedHostsFuture
                ).get(120, TimeUnit.SECONDS);
            } catch (Exception ignored) {}

            fingerprintPool.shutdownNow();

            // ── Status dos módulos passivos ───────────────────────────────────
            moduleStatus.put(ScanCheck.ROBOTS.name(),            moduleStateVerificado(robotsFuture, ROBOTS_RESPONDEU));
            moduleStatus.put(ScanCheck.SECURITY_TXT.name(),      moduleStateVerificado(secTxtFuture, SECURITY_TXT_RESPONDEU));
            moduleStatus.put(ScanCheck.DNS_EMAIL.name(),         moduleState(dnsFuture));
            moduleStatus.put(ScanCheck.HTTP_METHODS.name(),      moduleStateVerificado(methodsFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.DIRECTORY_LISTING.name(), moduleStateVerificado(dirListFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.SUBDOMAIN_TAKEOVER.name(),moduleState(takeoverFuture));
            moduleStatus.put(ScanCheck.SOURCE_MAPS.name(),       moduleStateVerificado(sourceMapFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.HOST_HEADER.name(),       moduleStateVerificado(hostHeaderFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.API_DOCS.name(),          moduleStateVerificado(apiDocsFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.GRAPHQL.name(),           moduleStateVerificado(graphQlFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.CERT_TRANSPARENCY.name(),moduleStateVerificado(certTransFuture, CT_RESPONDEU));
            moduleStatus.put(ScanCheck.TECH_FINGERPRINT.name(), moduleState(fingerprintFuture));
            moduleStatus.put(ScanCheck.CVE.name(),               moduleStateVerificado(cveFuture, CVE_RESPONDEU));
            moduleStatus.put(ScanCheck.RELATED_HOSTS.name(),     moduleState(relatedHostsFuture));

            // Quem estourou o teto de 120s continuaria "rodando" no feed para sempre:
            // quem marca OK é a própria tarefa, e a que não terminou não marca nada.
            progresso.sincroniza(moduleStatus);

            // getNow devolve null tanto para o módulo que não terminou dentro do
            // teto quanto para o que terminou em exceção — e nos dois casos o
            // que sabemos é nada, não "nada encontrado". Quem só quer a lista de
            // achados segue com lista vazia; quem responde "existe?" responde null.
            RobotsTxtService.RobotsTxtResult robots                 = robotsFuture.getNow(null);
            List<String>                  sensitiveRobotsPaths     = robots == null
                    ? List.of() : robots.sensitivePaths();
            Boolean                       robotsTxtPresent         = robots == null
                    ? null : robots.present();
            List<HttpMethodFinding>       dangerousHttpMethods     = achadosDe(methodsFuture);
            List<DirectoryListingFinding> directoryListingFindings = achadosDe(dirListFuture);
            DnsSecurityResult             dnsSecurityResult        = dnsFuture.getNow(null);
            TechFingerprintResult             techFingerprint      = fingerprintFuture.getNow(null);
            List<SubdomainTakeoverFinding>    takeoverFindings     = takeoverFuture.getNow(List.of());
            CertTransparencyResult               certTransparency     = certTransFuture.getNow(null);
            List<HostHeaderFinding>    hostHeaderFindings   = achadosDe(hostHeaderFuture);
            List<SourceMapFinding>     sourceMapFindings    = achadosDe(sourceMapFuture);
            List<ApiDocsExposureFinding>         apiDocsExposure      = achadosDe(apiDocsFuture);
            List<GraphQlIntrospectionFinding>    graphQlIntrospection = achadosDe(graphQlFuture);
            CVECorrelationService.Correlacao cveCorrelacao         = cveFuture.getNow(null);
            List<CVEFinding>              cveFindings              = cveCorrelacao != null
                    ? cveCorrelacao.achados() : List.of();
            List<RelatedHostHeaders>      relatedHostHeaders       = relatedHostsFuture.getNow(List.of());

            SecurityTxtService.SecurityTxtResult securityTxt = secTxtFuture.getNow(null);
            Boolean secTxtFound   = securityTxt == null ? null : securityTxt.found();
            String  secTxtContact = securityTxt == null ? null : securityTxt.contact();

            ScoreResult passiveScore = scoreService.calculate(
                    sslInfo, tlsDetails, analyzedHeaders, redirectsToHttps,
                    false, inputSurfaceDetected, false, false, false, List.of(),
                    null, cookieIssues, sensitiveRobotsPaths, serverVersionExposed,
                    List.of(), dangerousHttpMethods, secTxtFound,
                    List.of(), directoryListingFindings, dnsSecurityResult, null,
                    cveFindings, apiDocsExposure, graphQlIntrospection, jwtSecurity,
                    List.of(), List.of(), hostHeaderFindings, sourceMapFindings, List.of()
            );

            scoreService.appendPartialNote(passiveScore, naoConcluidas(moduleStatus));
            scoreService.appendPassiveScopeNote(passiveScore, CHECKS_ATIVOS);

            // ── Monta resultado passivo ────────────────────────────────────────
            ScanResult passiveResult = ScanResult.builder()
                    .lang(idiomaDaRequisicao())
                    .degradedModules(semVeredito(moduleStatus))
                    .url(inputUrl).finalUrl(fetch.getFinalUrl())
                    .analyzedHost(analyzedHost)
                    .httpStatus(fetch.getStatusCode())
                    .redirectsToHttps(redirectsToHttps)
                    .sslInfo(sslInfo).tlsDetails(tlsDetails)
                    .headers(analyzedHeaders).serverVersionExposed(serverVersionExposed)
                    .activeMode(false).inputSurfaceDetected(inputSurfaceDetected)
                    .formSurface(fetch.getFormSurface())
                    .dbErrorLeakageSuspected(false).xssProbePerformed(false)
                    .reflectedXssSuspected(false).openPorts(List.of())
                    .corsResult(null).cookieIssues(cookieIssues)
                    .sensitiveRobotsPaths(sensitiveRobotsPaths).robotsTxtPresent(robotsTxtPresent)
                    .sensitiveFiles(List.of())
                    .dangerousHttpMethods(dangerousHttpMethods)
                    .securityTxtPresent(secTxtFound).securityTxtContact(secTxtContact)
                    .openRedirectFindings(List.of())
                    .directoryListingFindings(directoryListingFindings)
                    .dnsSecurityResult(dnsSecurityResult).wafDetectionResult(null)
                    .techFingerprint(techFingerprint).cveFindings(cveFindings)
                    .subdomainTakeover(takeoverFindings)
                    .certTransparency(certTransparency)
                    .apiDocsExposure(apiDocsExposure)
                    .graphQlIntrospection(graphQlIntrospection)
                    .jwtSecurity(jwtSecurity)
                    .pathTraversal(List.of())
                    .ssrfFindings(List.of())
                    .hostHeaderFindings(hostHeaderFindings)
                    .sourceMapFindings(sourceMapFindings)
                    .crlfFindings(List.of())
                    .changes(scanChangeDetector.detect(
                            buildPartialForDiff(passiveScore, sslInfo, analyzedHeaders,
                                    serverVersionExposed, dangerousHttpMethods, List.of(),
                                    dnsSecurityResult, null, techFingerprint, List.of(), moduleStatus),
                            previousScan))                             // ← change detection
                    .moduleStatus(moduleStatus)
                    .relatedHostHeaders(relatedHostHeaders)
                    .score(passiveScore)
                    .build();

            // Compliance gerado após montagem do passiveResult (necessita do objeto completo)
            impactLabelService.rotular(passiveResult);
            passiveResult.setCompliance(complianceMappingService.generate(passiveResult));

            // ── Fase 3: ownership check ────────────────────────────────────────
            // Posse é exigida SEMPRE. Antes havia uma heurística
            // (requiresOwnershipForActiveScan) que dispensava a checagem quando o
            // alvo "parecia bem configurado" — invertida: liberava justamente os
            // scans ativos contra sites de terceiros bem mantidos. Quão hardened o
            // alvo é não diz nada sobre ter autorização para atacá-lo.
            if (active) {
                // Só equipe da plataforma dispensa a prova de posse. Antes era
                // `role == OWNER || role == ADMIN` — e /auth/register entrega OWNER
                // a quem se cadastrar, o que tornava a checagem opcional para todos.
                boolean bypassOwnership = platformStaffService.isStaff(currentUser);
                if (!bypassOwnership) {
                    exigePosse(host, currentUser, passiveResult, "Scan ativo não autorizado para este domínio. ");
                    // Os módulos ativos rodam no host de chegada. Conferir só o pedido deixava
                    // quem provasse um domínio redirecioná-lo para o site de outra pessoa e
                    // atacar o site dela daqui (BUG-40).
                    if (!ScannerHttp.mesmoSite(host, analyzedHost)) {
                        exigePosse(analyzedHost, currentUser, passiveResult, "O endereço pedido redireciona para "
                                + analyzedHost + ", que não tem a propriedade verificada. ");
                    }
                }
            }

            if (!active) {
                scanCacheService.put(cacheKey, passiveResult);
                Account account = currentUser != null ? currentUser.getAccount() : null;
                scanHistoryService.save(passiveResult, account, origin);
                if (currentUser != null) {
                    auditService.log(currentUser, AuditAction.SCAN_COMPLETED,
                            "passive — " + inputUrl + " — score=" + passiveResult.getScore().getScore());
                    degradationNotificationService.checkAndNotify(passiveResult, account);
                }
                return passiveResult;
            }

            // ── Fase 4: checks ativos — PARALELOS ─────────────────────────────
            ExecutorService activePool =
                    Executors.newFixedThreadPool(6, IdiomaThreads.fabrica("scan-ativo"));

            var corsFuture     = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.CORS,
                            () -> corsAnalyzerService.analyze(target)), activePool).exceptionally(e -> null);
            var filesFuture    = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.SENSITIVE_FILES,
                            () -> sensitiveFileService.scan(target)), activePool).exceptionally(e -> null);
            var wafFuture      = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.WAF,
                            () -> wafDetectionService.scan(target)), activePool).exceptionally(e -> null);
            var redirectFuture = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.OPEN_REDIRECT,
                            () -> openRedirectService.scan(analysisUrl, target)), activePool).exceptionally(e -> null);
            var xssFuture = inputSurfaceDetected
                    ? CompletableFuture.supplyAsync(progresso.acompanha(ScanCheck.REFLECTED_XSS,
                            () -> xssProbeService.reflectedMarkerAppears(target)), activePool).exceptionally(e -> null)
                    : CompletableFuture.completedFuture(false);
            var dbFuture = inputSurfaceDetected
                    ? CompletableFuture.supplyAsync(progresso.acompanha(ScanCheck.DB_ERROR,
                            () -> errorDisclosureService.detectsDbErrorLeakage(target)), activePool).exceptionally(e -> null)
                    : CompletableFuture.completedFuture(false);
            var pathTraversalFuture = inputSurfaceDetected
                    ? CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.PATH_TRAVERSAL,
                                    () -> pathTraversalService.scan(target)), activePool).exceptionally(e -> null)
                    : CompletableFuture.completedFuture(List.<PathTraversalFinding>of());
            // CRLF roda SEMPRE em modo ativo — inclui path injection que não depende de parâmetros
            var crlfFuture = CompletableFuture.supplyAsync(
                    progresso.acompanha(ScanCheck.CRLF,
                            () -> crlfService.scan(target)), activePool).exceptionally(e -> null);
            var ssrfFuture = inputSurfaceDetected
                    ? CompletableFuture.supplyAsync(
                            progresso.acompanha(ScanCheck.SSRF,
                                    () -> ssrfService.scan(target)), activePool).exceptionally(e -> null)
                    : CompletableFuture.completedFuture(List.<SsrfFinding>of());
            var portFuture = (host != null && !host.isBlank())
                    ? CompletableFuture.supplyAsync(progresso.acompanha(ScanCheck.PORT_SCAN,
                            () -> portScanService.scanCommonPorts(host)), activePool).exceptionally(e -> List.of())
                    : CompletableFuture.completedFuture(List.<PortFinding>of());

            try {
                CompletableFuture.allOf(
                        corsFuture, filesFuture, wafFuture, redirectFuture,
                        xssFuture, dbFuture, portFuture, pathTraversalFuture, ssrfFuture, crlfFuture
                ).get(120, TimeUnit.SECONDS);
            } catch (Exception ignored) {}

            activePool.shutdownNow();

            // ── Status dos módulos ativos ─────────────────────────────────────
            // Probes dependentes de superfície de input (query params): SKIPPED quando ausentes.
            moduleStatus.put(ScanCheck.CORS.name(),            moduleStateVerificado(corsFuture, CORS_RESPONDEU));
            moduleStatus.put(ScanCheck.SENSITIVE_FILES.name(), moduleStateVerificado(filesFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.WAF.name(),             moduleStateVerificado(wafFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.OPEN_REDIRECT.name(),   moduleStateVerificado(redirectFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.CRLF.name(),            moduleStateVerificado(crlfFuture, Objects::nonNull));
            moduleStatus.put(ScanCheck.PORT_SCAN.name(),
                    (host != null && !host.isBlank()) ? moduleState(portFuture) : "SKIPPED");
            moduleStatus.put(ScanCheck.REFLECTED_XSS.name(),
                    inputSurfaceDetected ? moduleStateVerificado(xssFuture, Objects::nonNull) : "SKIPPED");
            moduleStatus.put(ScanCheck.DB_ERROR.name(),
                    inputSurfaceDetected ? moduleStateVerificado(dbFuture, Objects::nonNull) : "SKIPPED");
            moduleStatus.put(ScanCheck.PATH_TRAVERSAL.name(),
                    inputSurfaceDetected ? moduleStateVerificado(pathTraversalFuture, Objects::nonNull) : "SKIPPED");
            moduleStatus.put(ScanCheck.SSRF.name(),
                    inputSurfaceDetected ? moduleStateVerificado(ssrfFuture, Objects::nonNull) : "SKIPPED");

            // Além do timeout, esta passada é o que transforma em PULADO os probes que
            // não tinham onde rodar — sem superfície de input, sem host para as portas.
            progresso.sincroniza(moduleStatus);

            CorsResult                 corsResult            = corsFuture.getNow(null);
            List<SensitiveFileFinding> sensitiveFiles        = achadosDe(filesFuture);
            WafDetectionResult         wafDetectionResult    = wafFuture.getNow(null);
            List<OpenRedirectFinding>  openRedirectFindings  = achadosDe(redirectFuture);
            boolean xssProbePerformed     = inputSurfaceDetected;
            boolean reflectedXssSuspected = Boolean.TRUE.equals(xssFuture.getNow(null));
            boolean dbErrorLeakage        = Boolean.TRUE.equals(dbFuture.getNow(null));
            List<PortFinding> openPorts           = portFuture.getNow(List.of());
            List<PathTraversalFinding> pathTraversal = achadosDe(pathTraversalFuture);
            List<SsrfFinding> ssrfFindings = achadosDe(ssrfFuture);
            List<CrlfFinding> crlfFindings = achadosDe(crlfFuture);

            ScoreResult score = scoreService.calculate(
                    sslInfo, tlsDetails, analyzedHeaders, redirectsToHttps,
                    true, inputSurfaceDetected, dbErrorLeakage,
                    xssProbePerformed, reflectedXssSuspected, openPorts,
                    corsResult, cookieIssues, sensitiveRobotsPaths, serverVersionExposed,
                    sensitiveFiles, dangerousHttpMethods, secTxtFound,
                    openRedirectFindings, directoryListingFindings,
                    dnsSecurityResult, wafDetectionResult, cveFindings,
                    apiDocsExposure, graphQlIntrospection, jwtSecurity,
                    pathTraversal, ssrfFindings, hostHeaderFindings, sourceMapFindings, crlfFindings
            );

            scoreService.appendPartialNote(score, naoConcluidas(moduleStatus));

            ScanResult result = ScanResult.builder()
                    .lang(idiomaDaRequisicao())
                    .degradedModules(modulosDegradados(moduleStatus))
                    .url(inputUrl).finalUrl(fetch.getFinalUrl())
                    .analyzedHost(analyzedHost)
                    .httpStatus(fetch.getStatusCode())
                    .redirectsToHttps(redirectsToHttps)
                    .sslInfo(sslInfo).tlsDetails(tlsDetails)
                    .headers(analyzedHeaders).serverVersionExposed(serverVersionExposed)
                    .activeMode(true).inputSurfaceDetected(inputSurfaceDetected)
                    .formSurface(fetch.getFormSurface())
                    .dbErrorLeakageSuspected(dbErrorLeakage)
                    .xssProbePerformed(xssProbePerformed)
                    .reflectedXssSuspected(reflectedXssSuspected)
                    .openPorts(openPorts)
                    .sharedHostingPorts(PortScanService.pareceHospedagemCompartilhada(openPorts))
                    .corsResult(corsResult)
                    .cookieIssues(cookieIssues)
                    .sensitiveRobotsPaths(sensitiveRobotsPaths).robotsTxtPresent(robotsTxtPresent)
                    .sensitiveFiles(sensitiveFiles)
                    .dangerousHttpMethods(dangerousHttpMethods)
                    .securityTxtPresent(secTxtFound).securityTxtContact(secTxtContact)
                    .openRedirectFindings(openRedirectFindings)
                    .directoryListingFindings(directoryListingFindings)
                    .dnsSecurityResult(dnsSecurityResult).wafDetectionResult(wafDetectionResult)
                    .techFingerprint(techFingerprint).cveFindings(cveFindings)
                    .subdomainTakeover(takeoverFindings)
                    .certTransparency(certTransparency)
                    .apiDocsExposure(apiDocsExposure)
                    .graphQlIntrospection(graphQlIntrospection)
                    .jwtSecurity(jwtSecurity)
                    .pathTraversal(pathTraversal)
                    .ssrfFindings(ssrfFindings)
                    .hostHeaderFindings(hostHeaderFindings)
                    .sourceMapFindings(sourceMapFindings)
                    .crlfFindings(crlfFindings)
                    .changes(scanChangeDetector.detect(              // ← change detection
                            buildPartialForDiff(score, sslInfo, analyzedHeaders,
                                    serverVersionExposed, dangerousHttpMethods, openPorts,
                                    dnsSecurityResult, wafDetectionResult, techFingerprint, sensitiveFiles,
                                    moduleStatus),
                            previousScan))
                    .moduleStatus(moduleStatus)
                    .relatedHostHeaders(relatedHostHeaders)
                    .score(score)
                    .build();

            // Depois do build: a derivação lê o resultado montado (caminho, cookies,
            // formulário, JWT). Não entra no score — é eixo paralelo.
            impactLabelService.rotular(result);
            result.setCompliance(complianceMappingService.generate(result));

            scanCacheService.put(cacheKey, result);
            Account account = currentUser != null ? currentUser.getAccount() : null;
            scanHistoryService.save(result, account, origin);
            if (currentUser != null) {
                auditService.log(currentUser, AuditAction.SCAN_COMPLETED,
                        "active — " + inputUrl + " — score=" + result.getScore().getScore());
                degradationNotificationService.checkAndNotify(result, account);
            }
            return result;

        } catch (OwnershipNotVerifiedException e) {
            throw e;
        } catch (Exception e) {
            Throwable cause = e.getCause() != null ? e.getCause() : e;
            throw new RuntimeException(
                    "Erro ao executar scan: " + cause.getClass().getSimpleName()
                            + (cause.getMessage() != null ? " — " + cause.getMessage() : ""), e);
        } finally {
            passivePool.shutdownNow();
        }
    }

    /**
     * Monta um ScanResult parcial só para diff — não inclui campos
     * que não existem neste ponto (ex: corsResult no passivo).
     */
    private ScanResult buildPartialForDiff(
            ScoreResult score, SSLInfo sslInfo, Map<String, String> headers,
            boolean serverVersionExposed, List<HttpMethodFinding> methods,
            List<PortFinding> ports, DnsSecurityResult dns,
            WafDetectionResult waf, TechFingerprintResult tech,
            List<SensitiveFileFinding> files, Map<String, String> moduleStatus) {
        return ScanResult.builder()
                // Sem isto o detector não separa "sumiu" de "não foi verificado".
                .moduleStatus(moduleStatus)
                // O idioma entra mesmo num resultado que só serve para o diff: o
                // detector compara o valor cru do cabeçalho apenas entre scans do
                // MESMO idioma, e sem o carimbo aqui ele nunca reconheceria o par.
                .lang(idiomaDaRequisicao())
                .score(score).sslInfo(sslInfo).headers(headers)
                .serverVersionExposed(serverVersionExposed)
                .dangerousHttpMethods(methods).openPorts(ports)
                .dnsSecurityResult(dns).wafDetectionResult(waf)
                .techFingerprint(tech).sensitiveFiles(files)
                .build();
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    /** CT respondeu: null é "nem o crt.sh nem o certspotter responderam". */
    static final java.util.function.Predicate<CertTransparencyResult> CT_RESPONDEU = Objects::nonNull;

    /** NVD respondeu: null é exceção no caminho; {@code completa} false, alguma consulta falhou. */
    static final java.util.function.Predicate<CVECorrelationService.Correlacao> CVE_RESPONDEU =
            c -> c != null && c.completa();

    /** robots.txt respondeu: null é "sem veredito"; {@code completo} false, algum caminho ficou sem resposta. */
    static final java.util.function.Predicate<RobotsTxtService.RobotsTxtResult> ROBOTS_RESPONDEU =
            r -> r != null && r.completo();

    /** security.txt respondeu: null é "não foi achado, e algum dos dois endereços não respondeu". */
    static final java.util.function.Predicate<SecurityTxtService.SecurityTxtResult> SECURITY_TXT_RESPONDEU =
            Objects::nonNull;

    /** CORS respondeu: {@code tested} false é "nada achado, e um dos dois pedidos não respondeu". */
    static final java.util.function.Predicate<CorsResult> CORS_RESPONDEU =
            c -> c != null && c.isTested();

    /**
     * Os achados de um módulo. Sem veredito ({@code null}) vira lista vazia aqui: quem diz
     * que o módulo não foi verificado é o {@code moduleStatus}, e o laudo sempre levou
     * lista nestes campos.
     */
    private static <T> List<T> achadosDe(CompletableFuture<List<T>> f) {
        List<T> achados = f.getNow(null);
        return achados != null ? achados : List.of();
    }

    /**
     * Estado de um módulo: completou dentro do orçamento da fase (sucesso ou fallback
     * via exceptionally) = "OK"; não completou a tempo = "TIMEOUT" (não verificado —
     * não tratar como "seguro"). SKIPPED é atribuído à parte para probes condicionais.
     */
    private static String moduleState(CompletableFuture<?> f) {
        return f.isDone() ? "OK" : "TIMEOUT";
    }

    /**
     * Estado de um módulo cuja resposta pode não vir: serviço externo (NVD, logs de CT),
     * arquivo do alvo (robots.txt, security.txt) ou sonda no alvo (ver {@link Sondagem}).
     * Terminar a tempo não basta, a resposta precisa ter vindo. Sem ela, o módulo sai
     * "ERROR" e entra no aviso de resultado parcial.
     *
     * Antes saía "OK" com lista vazia, e "sem CVE" era igual a "o NVD não respondeu"
     * (BUG-16 do cyberaudit-qa). Com os arquivos do alvo, "ausente" era igual a
     * "demorou demais" (BUG-23), e com as sondas, "nada exposto" também (BUG-25). O
     * future já trocou exceção por null (exceptionally), então o getNow não lança.
     */
    static <T> String moduleStateVerificado(CompletableFuture<T> f,
                                            java.util.function.Predicate<T> respondeu) {
        if (!f.isDone()) return "TIMEOUT";
        return respondeu.test(f.getNow(null)) ? "OK" : "ERROR";
    }

    /**
     * Verificações que não concluíram — timeout ou erro.
     *
     * SKIPPED fica de fora: é decisão do scan (probe de injeção sem parâmetro para
     * injetar, port scan sem host), não falha de coleta. Avisar sobre o que foi
     * deliberadamente pulado transformaria a nota em ruído e ensinaria o cliente a
     * ignorá-la.
     */
    private static List<ScanCheck> naoConcluidas(Map<String, String> moduleStatus) {
        return moduleStatus.entrySet().stream()
                .filter(e -> "TIMEOUT".equals(e.getValue()) || "ERROR".equals(e.getValue()))
                .map(e -> {
                    try { return ScanCheck.valueOf(e.getKey()); }
                    catch (IllegalArgumentException ex) { return null; }
                })
                .filter(Objects::nonNull)
                .toList();
    }

    /**
     * Módulos da barra lateral com alguma verificação não concluída.
     *
     * Sem isto a barra lateral marcava ✓ verde num módulo cuja verificação nunca
     * rodou — afirmando "seguro" sobre o que o scan não chegou a apurar, que é o
     * pior tipo de erro num produto de auditoria.
     */
    private static List<String> modulosDegradados(Map<String, String> moduleStatus) {
        return naoConcluidas(moduleStatus).stream()
                .map(ScanCheck::moduloUi)
                .distinct()
                .toList();
    }

    /** As verificações que só rodam em scan ativo. */
    private static final List<ScanCheck> CHECKS_ATIVOS =
            Arrays.stream(ScanCheck.values()).filter(ScanCheck::ativa).toList();

    /**
     * Módulos sobre os quais um scan passivo não tem veredito.
     *
     * O {@link #modulosDegradados} cobria só a falha de coleta — timeout e erro. Num
     * scan passivo os probes ativos simplesmente não rodam, então não entram no
     * {@code moduleStatus}, então não eram reportados: Open Redirect, CRLF, Path
     * Traversal e SSRF apareciam <b>SECURE</b> na barra lateral, porque a lista de
     * achados deles vinha vazia e vazio virava verde.
     *
     * É o mesmo defeito que o {@code ⚠ NÃO VERIFICADO} foi criado para corrigir, só
     * que por outra causa — e por isso passou. Aqui as duas causas convergem: para o
     * cliente, "não concluiu" e "não foi aplicada" dizem a mesma coisa sobre o que
     * ele pode confiar.
     *
     * Vale por outro motivo também: este campo atravessa o {@code applyEntitlement},
     * e as notas do breakdown não. É o único canal que leva o aviso a guest e FREE —
     * justamente quem só consegue rodar passivo.
     */
    private static List<String> semVeredito(Map<String, String> moduleStatus) {
        return Stream.concat(
                        modulosDegradados(moduleStatus).stream(),
                        CHECKS_ATIVOS.stream().map(ScanCheck::moduloUi))
                .distinct()
                .toList();
    }

    private void recusaInfraestruturaDoProvedor(String host) {
        if (hostingProviderPolicy.isProviderInfrastructure(host)) {
            throw new DomainBlockedException(
                    "Scan bloqueado: '" + host + "' é infraestrutura do provedor de "
                            + "hospedagem desta plataforma e não pode ser escaneado daqui.");
        }
    }

    private void exigePosse(String host, AppUser user, ScanResult passiveResult, String motivo) {
        Account account = user != null ? user.getAccount() : null;
        if (domainProtectionService.isOwnershipVerified(host, account)) return;
        throw new OwnershipNotVerifiedException(passiveResult, host,
                motivo + "Apenas o proprietário verificado pode executar scans ativos. "
                        + "Acesse /scan/verify-token?host=" + host
                        + " para obter as instruções de verificação.");
    }

    private String normalizeUrl(String url) {
        String u = url.trim();
        if (!u.startsWith("http://") && !u.startsWith("https://")) u = "https://" + u;
        return u;
    }
    private String toHttps(String url) {
        if (url.startsWith("https://")) return url;
        if (url.startsWith("http://"))  return "https://" + url.substring(7);
        return "https://" + url;
    }
    private String toHttp(String url) {
        if (url.startsWith("http://"))  return url;
        if (url.startsWith("https://")) return "http://" + url.substring(8);
        return "http://" + url;
    }
    private String extractHostSafe(String url) {
        try { return URI.create(url).getHost(); }
        catch (Exception e) { return null; }
    }
    // v4: endereço completo e conta na chave (BUG-17).
    private static final String CACHE_VERSION = "v4";

    /**
     * O idioma entra na chave porque o resultado guardado já tem o TEXTO montado:
     * sem isso, um scan feito em português seria devolvido a quem pediu inglês,
     * pelos 2 minutos de TTL.
     *
     * Custa refazer o scan uma vez por idioma no mesmo host dentro da janela. O
     * conserto sem esse custo é o resultado guardar ID + parâmetros e o texto ser
     * montado na saída — mudança de contrato, grande, e que esta etapa não faz.
     *
     * Usa só o idioma, não o locale inteiro: en-US e en-GB leem o mesmo catálogo e
     * não têm motivo para ocupar entradas separadas.
     */
    /**
     * Idioma em que os textos deste scan estão sendo montados.
     *
     * Mesma fonte da chave de cache, de propósito: se as duas divergissem, o
     * resultado servido de cache viria carimbado com um idioma que não é o dele.
     * Vale nos três caminhos — o síncrono roda na thread da requisição, o assíncrono
     * propaga o locale, e o agendado o define a partir do que ficou guardado no
     * agendamento ({@code ScheduledScanService.idiomaDe}).
     */
    private String idiomaDaRequisicao() {
        return LocaleContextHolder.getLocale().getLanguage();
    }

    /**
     * Chave do cache de scan: quem pediu + endereço + modo + idioma.
     *
     * Era só host + modo + idioma, e isso trazia dois defeitos (BUG-17 do cyberaudit-qa):
     *
     * - Endereço. Por 2 minutos, outro caminho do mesmo host recebia o primeiro resultado.
     *   No ativo, a busca do Juice Shop voltava com o scan da home: as sondas de XSS e SQL
     *   rodam no parâmetro da URL, e o SQLi sumia. No passivo também erra, porque os
     *   headers, os cookies e a tecnologia vêm da página pedida. Decisão do dono: caminho
     *   e query entram em todo modo.
     * - Conta. O acerto sai antes do {@code runScan}, que é quem grava o histórico, calcula
     *   as {@code changes} com a conta de quem pediu, registra a auditoria e confere a prova
     *   de posse do ativo. Outra conta recebia o resultado sem nada disso. Decisão do dono:
     *   a conta entra na chave; membros da mesma conta dividem a entrada (o histórico é da
     *   conta), e visitantes dividem uma entre si.
     *
     * O idioma continua na chave pelo motivo explicado acima.
     */
    private String buildCacheKey(String url, boolean active, AppUser user) {
        return CACHE_VERSION + ":scan:" + quemPediu(user) + ":" + enderecoDe(url)
                + ":active=" + active
                + ":lang=" + LocaleContextHolder.getLocale().getLanguage();
    }

    /** Conta de quem pediu; visitantes dividem uma entrada. */
    private static String quemPediu(AppUser user) {
        if (user == null) return "guest";
        if (user.getAccount() != null && user.getAccount().getId() != null) {
            return "conta=" + user.getAccount().getId();
        }
        return "usuario=" + user.getId();
    }

    /**
     * Esquema + host + porta + caminho + query. O caminho é normalizado como no
     * histórico ({@code ScanHistoryService.normalizarCaminho}): sem barra e com barra no
     * fim são o mesmo endereço. O fragmento (#) fica de fora, porque nunca chega ao
     * servidor.
     */
    private static String enderecoDe(String url) {
        try {
            URI u = URI.create(url);
            if (u.getHost() == null) return url;
            return u.getScheme() + "://" + u.getHost()
                    + (u.getPort() != -1 ? ":" + u.getPort() : "")
                    + ScanHistoryService.normalizarCaminho(u.getRawPath())
                    + (u.getRawQuery() != null ? "?" + u.getRawQuery() : "");
        } catch (Exception e) {
            return url;
        }
    }
}