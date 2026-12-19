package com.joao.cyberaudit.model;

import com.joao.cyberaudit.dto.ComplianceReport;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.List;
import java.util.Map;

@Getter @Setter @Builder(toBuilder = true) @AllArgsConstructor @NoArgsConstructor
public class ScanResult {

    private String url;
    private String finalUrl;
    private int    httpStatus;

    /**
     * Host cujos headers de resposta foram efetivamente analisados (após redirects).
     * Explicita "de qual host são estes headers" — evita confundir com headers de
     * subdomínios de API (ex: server.exemplo.com) que o usuário pode ver no DevTools.
     */
    private String analyzedHost;

    private boolean    redirectsToHttps;
    private SSLInfo    sslInfo;
    private TlsDetails tlsDetails;

    private Map<String, String> headers;
    private boolean             serverVersionExposed;

    private boolean           activeMode;
    /**
     * Superfície de QUERY: a URL tem "?". É o que gateia os probes de XSS, SQLi e
     * path traversal, que precisam de parâmetro para funcionar. Não confundir com
     * "a página coleta dado" — para isso existe o {@link #formSurface}.
     */
    private boolean           inputSurfaceDetected;

    /** O que a página coleta do visitante, lido do HTML (formulário, senha, cartão). */
    private FormSurfaceResult formSurface;

    /**
     * O que há para perder nesta página. Eixo separado do score: a nota diz quão
     * frágil está a configuração, este rótulo diz o que está em jogo.
     */
    private ImpactLevel       impact;

    /**
     * O que sustenta o {@link #impact}: o campo da página que decidiu o nível.
     * Guest/FREE recebem só a ORIGEM de cada sinal, sem o detalhe — ver
     * {@code ScanEntitlementService}.
     */
    private List<ImpactSignal> impactSignals;

    /**
     * Sinais do DOMÍNIO que não dizem o que esta página coleta: cookie de sessão,
     * JWT, documentação de API, GraphQL. Aparecem ao lado do rótulo e não mexem no
     * nível. Guest/FREE recebem só a origem, como nos {@link #impactSignals}.
     */
    private List<ImpactSignal> impactIndicators;

    /**
     * Por que não há {@link #impact}: a página não foi lida (bloqueio, erro, sem
     * HTML) ou é montada por JavaScript. Nulo quando o rótulo foi determinado — e
     * em laudo anterior a este campo.
     */
    private ImpactUndetermined impactUndetermined;

    /**
     * Caminhos de conta e checkout que esta página linka, para escanear em seguida.
     * Visível a todo plano: são links públicos da página, e escanear é o que o plano
     * gratuito já faz.
     */
    private List<SuggestedPath> suggestedPaths;

    /**
     * Loja em plataforma hospedada (Shopify, VTEX, Nuvemshop): o checkout é dela,
     * não do lojista. Não mexe no nível; é aviso. Nulo quando não há.
     */
    private String            managedPlatform;
    private boolean           dbErrorLeakageSuspected;
    private boolean           xssProbePerformed;
    private boolean           reflectedXssSuspected;
    private List<PortFinding> openPorts;

    /**
     * As portas abertas têm cara de hospedagem compartilhada (cPanel): FTP, e-mail e
     * DNS são do servidor da hospedagem, fora do controle do dono do site. O laudo
     * anota isso, e o score não pune o pacote padrão da hospedagem — só o que é risco
     * real mesmo assim (FTP em texto plano, TELNET, banco exposto).
     */
    private boolean sharedHostingPorts;

    private WafDetectionResult wafDetectionResult;

    private CorsResult          corsResult;
    private List<CookieFinding> cookieIssues;
    private List<String>        sensitiveRobotsPaths;

    /**
     * {@code null} = o módulo não concluiu (timeout ou erro), não "não existe".
     *
     * Enquanto era primitivo, um módulo que não terminou virava {@code false} e
     * o laudo afirmava ausência de um arquivo que o scanner nunca chegou a
     * pedir. Vale o mesmo para {@code securityTxtPresent}.
     */
    private Boolean             robotsTxtPresent;

    private List<SensitiveFileFinding>    sensitiveFiles;
    private List<HttpMethodFinding>       dangerousHttpMethods;
    /** {@code null} = não verificado. Ver {@link #robotsTxtPresent}. */
    private Boolean                       securityTxtPresent;
    private String                        securityTxtContact;
    private DnsSecurityResult             dnsSecurityResult;
    private List<OpenRedirectFinding>     openRedirectFindings;
    private List<DirectoryListingFinding> directoryListingFindings;

    private TechFingerprintResult             techFingerprint;
    private List<CVEFinding>                  cveFindings;
    private List<ScanChange>                  changes;
    private List<SubdomainTakeoverFinding>    subdomainTakeover;
    private CertTransparencyResult            certTransparency;
    private List<ApiDocsExposureFinding>      apiDocsExposure;
    private List<GraphQlIntrospectionFinding> graphQlIntrospection;
    private List<JwtSecurityFinding>          jwtSecurity;
    private List<PathTraversalFinding>        pathTraversal;
    private List<SsrfFinding>                ssrfFindings;
    private List<HostHeaderFinding>           hostHeaderFindings;
    private List<SourceMapFinding>            sourceMapFindings;
    private List<CrlfFinding>                crlfFindings;

    /**
     * Idioma em que os textos deste resultado foram montados (subtag: "pt", "en").
     *
     * O título, o impacto e a correção de cada achado são texto pronto, montado no
     * idioma da requisição e guardado assim — no cache, no histórico e no laudo do
     * agendamento. Quem lê depois em outro idioma vê a interface traduzida e os
     * achados no idioma de origem.
     *
     * Carimbar aqui é o que permite a tela AVISAR em vez de fingir que acompanhou a
     * troca. Some no JSON dos registros antigos, que não têm o carimbo — nesse caso
     * a tela não afirma nada, que é a resposta honesta para "não sei".
     *
     * O conserto de raiz é o resultado guardar ID + parâmetros e o texto ser
     * resolvido na saída; é mudança de contrato e continua em aberto.
     */
    private String lang;

    private ScoreResult score;

    /**
     * Status de execução por verificação: {@link ScanCheck#name()} → "OK" | "TIMEOUT"
     * | "ERROR" | "SKIPPED". Distingue "verificado e sem achado" de "não conseguiu
     * verificar".
     *
     * A chave era prosa em inglês ("HTTP fetch / headers"). Virou id de enum porque
     * texto solto não dá para traduzir nem para casar com o módulo da interface —
     * e era por não casar que a barra lateral marcava ✓ em módulo não verificado.
     */
    private Map<String, String> moduleStatus;

    /**
     * Ids de módulo da barra lateral com alguma verificação não concluída.
     *
     * Derivado do {@code moduleStatus} pelo {@code ScanCheck.moduloUi()}. Vem pronto
     * do Backend, e não montado no Frontend, porque quem sabe qual verificação
     * alimenta qual módulo é quem as executa — uma tabela paralela na interface
     * envelheceria em silêncio na primeira verificação nova.
     *
     * Só timeout e erro entram. SKIPPED não: é decisão do scan, não falha de coleta.
     */
    private List<String> degradedModules;

    /**
     * Headers de segurança de hosts relacionados (api., server., www. ...) — informativo,
     * não entra no score. Esclarece que outros hosts do site podem ter config diferente.
     */
    private List<RelatedHostHeaders> relatedHostHeaders;

    /** Mapeamento de conformidade LGPD / ISO 27001:2022 — computado pelo orchestrator */
    private ComplianceReport compliance;

    /**
     * true quando o requester (guest ou plano FREE) NÃO tem acesso ao detalhe:
     * as issues vêm sem impacto/correção e o breakdown fica travado no front.
     * Aplicado por {@code ScanEntitlementService} — nunca muta o resultado em cache.
     */
    private boolean detailsLocked;

    /**
     * A verificação terminou sem veredito ({@code ERROR} ou {@code TIMEOUT})?
     *
     * {@code SKIPPED} não entra: é decisão do scan. Resultado antigo do histórico, sem
     * {@code moduleStatus}, conta como verificado.
     */
    public boolean semVeredito(ScanCheck check) {
        String estado = moduleStatus == null ? null : moduleStatus.get(check.name());
        return "ERROR".equals(estado) || "TIMEOUT".equals(estado);
    }
}
