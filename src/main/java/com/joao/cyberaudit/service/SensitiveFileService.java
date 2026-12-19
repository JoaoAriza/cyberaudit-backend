package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.SensitiveFileFinding;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class SensitiveFileService {

    private static final List<FileTarget> TARGETS = List.of(
            new FileTarget("/.env",                    "CRITICAL"),
            new FileTarget("/.env.local",              "CRITICAL"),
            new FileTarget("/.env.production",         "CRITICAL"),
            new FileTarget("/.env.backup",             "CRITICAL"),
            new FileTarget("/wp-config.php",           "CRITICAL"),
            new FileTarget("/wp-config.php.bak",       "CRITICAL"),
            new FileTarget("/wp-config-sample.php",    "MEDIUM"),
            new FileTarget("/config.php",              "HIGH"),
            new FileTarget("/configuration.php",       "HIGH"),
            new FileTarget("/config/database.php",     "CRITICAL"),
            new FileTarget("/app/config/database.yml", "CRITICAL"),
            new FileTarget("/backup.sql",              "CRITICAL"),
            new FileTarget("/backup.zip",              "HIGH"),
            new FileTarget("/db.sql",                  "CRITICAL"),
            new FileTarget("/dump.sql",                "CRITICAL"),
            new FileTarget("/database.sql",            "CRITICAL"),
            new FileTarget("/.git/config",             "HIGH"),
            new FileTarget("/.git/HEAD",               "HIGH"),
            new FileTarget("/storage/logs/laravel.log","HIGH"),
            new FileTarget("/actuator/env",            "CRITICAL"),
            new FileTarget("/actuator/beans",          "HIGH"),
            new FileTarget("/actuator/mappings",       "MEDIUM"),
            new FileTarget("/application.properties",  "HIGH"),
            new FileTarget("/application.yml",         "HIGH"),
            new FileTarget("/server-status",           "MEDIUM"),
            new FileTarget("/phpinfo.php",             "HIGH"),
            new FileTarget("/.htpasswd",               "CRITICAL"),
            new FileTarget("/.htaccess",               "MEDIUM"),
            new FileTarget("/crossdomain.xml",         "MEDIUM"),
            new FileTarget("/clientaccesspolicy.xml",  "MEDIUM")
    );

    /**
     * Domínios onde QUALQUER pessoa consegue um subdomínio.
     *
     * Confiar em "*.cloudfront.net" é confiar em quem criar a próxima
     * distribuição — inclusive o atacante. Já "d26lpennugtm8s.cloudfront.net"
     * é uma distribuição só, nominal, e é uso correto.
     */
    private static final Set<String> HOSPEDAGEM_COMPARTILHADA = Set.of(
            "cloudfront.net", "amazonaws.com", "s3.amazonaws.com",
            "herokuapp.com", "azurewebsites.net", "blob.core.windows.net",
            "appspot.com", "web.app", "firebaseapp.com",
            "github.io", "netlify.app", "vercel.app", "pages.dev");

    /** Flash: {@code <allow-access-from domain="..."/>}. Aceita aspas simples ou duplas. */
    private static final Pattern ATRIBUTO_DOMINIO = Pattern.compile(
            "domain\\s*=\\s*[\"']([^\"']*)[\"']", Pattern.CASE_INSENSITIVE);

    /** Silverlight: {@code <domain uri="..."/>}. */
    private static final Pattern ATRIBUTO_URI = Pattern.compile(
            "uri\\s*=\\s*[\"']([^\"']*)[\"']", Pattern.CASE_INSENSITIVE);

    /** {@code <allow-http-request-headers-from ... headers="*"/>} — libera qualquer header. */
    private static final Pattern HEADERS_CURINGA = Pattern.compile(
            "headers\\s*=\\s*[\"']\\*[\"']", Pattern.CASE_INSENSITIVE);

    /** {@code secure="false"} — permite a política valer sobre HTTP puro. */
    private static final Pattern SECURE_FALSE = Pattern.compile(
            "secure\\s*=\\s*[\"']false[\"']", Pattern.CASE_INSENSITIVE);

    private final HttpClient client = ScannerHttp.newClientBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();

    /**
     * Procura os arquivos sensíveis da lista.
     *
     * {@code null} = não verificado: nada foi achado e algum pedido ficou sem resposta.
     * Ver {@link Sondagem}.
     */
    public List<SensitiveFileFinding> scan(String baseUrl) {
        String base = extractBase(baseUrl);
        if (base == null) return List.of();

        Sondagem<SensitiveFileFinding> sondagem = new Sondagem<>();
        for (FileTarget target : TARGETS) {
            sondagem.registra(probe(base, target, sondagem));
        }
        return sondagem.veredito();
    }

    private SensitiveFileFinding probe(String base, FileTarget target, Sondagem<?> sondagem) {
        try {
            String url = base + target.path;

            HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                    .GET()
                    .timeout(Duration.ofSeconds(5))
                    .header("User-Agent", ScannerHttp.USER_AGENT)
                    .build();

            HttpResponse<String> resp = client.send(
                    req, ScannerHttp.limitedString());

            int status = resp.statusCode();

            // Só reporta status 200 — exposição real confirmada.
            // 403/401 = bloqueio correto (não é vulnerabilidade — seria falso positivo).
            // 301/302/404/410/5xx = arquivo inexistente ou inacessível.
            if (status != 200) return null;

            String body = resp.body() == null ? "" : resp.body().trim();
            String contentType = resp.headers()
                    .firstValue("content-type").orElse("").toLowerCase();

            if (!isRealContent(target.path, body, contentType)) return null;

            String preview = body.length() > 150 ? body.substring(0, 150) + "..." : body;

            return new SensitiveFileFinding(
                    target.path, status, "EXPOSED", preview, target.severity);

        } catch (Exception e) {
            sondagem.falhou(e);
            return null;
        }
    }

    /**
     * Verifica se o body é realmente o arquivo sensível esperado.
     *
     * Problema principal: SPAs (React, Vue, Next) retornam HTTP 200 com
     * <!DOCTYPE html> para qualquer path — incluindo /actuator/env, /phpinfo.php, etc.
     * Precisamos distinguir o conteúdo real do HTML genérico de fallback.
     */
    boolean isRealContent(String path, String body, String contentType) {
        if (body.isBlank()) return false;

        String lower     = body.toLowerCase(Locale.ROOT);
        String lowerPath = path.toLowerCase(Locale.ROOT);

        // ── Gate de conteúdo binário ──────────────────────────────────────────
        // Um arquivo de config/credenciais (.env, wp-config, .sql, .php...) é
        // SEMPRE texto legível. Corpo binário aqui significa outra coisa: o
        // servidor devolveu a mesma resposta comprimida/opaca para qualquer path
        // (catch-all), e os bytes por acaso casaram com uma regra frouxa abaixo.
        //
        // Foi o falso positivo real: revestacabamentos.com.br reportou .env,
        // .env.local, .env.production, .env.backup e wp-config.php.bak com preview
        // IDÊNTICO e ilegível. Um .env de verdade (frrodas.com.br) chega como texto
        // legível e passa por aqui sem problema.
        //
        // Arquivos compactados são a exceção — .zip É binário por natureza e tem
        // a própria checagem de magic bytes mais abaixo.
        boolean compactado = lowerPath.endsWith(".zip") || lowerPath.endsWith(".tar.gz")
                || lowerPath.endsWith(".tgz");
        if (!compactado && !looksLikeText(body)) return false;

        boolean isHtml = lower.contains("<!doctype html") || lower.contains("<html");

        // ── Actuator (Spring Boot) ─────────────────────────────────────────────
        // JSON real contém campos específicos como "activeProfiles", "beans", etc.
        // HTML genérico de SPA não contém esses campos.
        if (lowerPath.contains("actuator")) {
            if (isHtml) return false; // SPA fallback — falso positivo
            // Conteúdo real do actuator é JSON
            return contentType.contains("application/json") ||
                    lower.contains("\"activeprofiles\"") ||
                    lower.contains("\"beans\"") ||
                    lower.contains("\"mappings\"") ||
                    lower.contains("\"propertysources\"") ||
                    lower.contains("\"contexts\"");
        }

        // ── phpinfo.php ────────────────────────────────────────────────────────
        // phpinfo real tem estrutura muito específica com tabelas PHP
        if (lowerPath.contains("phpinfo")) {
            if (!isHtml) return false;
            // phpinfo real contém estas strings específicas
            return lower.contains("php version") ||
                    lower.contains("phpinfo()") ||
                    lower.contains("php credits") ||
                    lower.contains("configuration file") ||
                    lower.contains("zend engine");
        }

        // ── Qualquer outro arquivo HTML → SPA fallback, descartar ─────────────
        if (isHtml) return false;

        // ── .env ──────────────────────────────────────────────────────────────
        if (lowerPath.endsWith(".env") ||
                lowerPath.endsWith(".env.local") ||
                lowerPath.endsWith(".env.production") ||
                lowerPath.endsWith(".env.backup")) {
            // .env real tem pares KEY=VALUE, geralmente com APP_, DB_, etc.
            return body.contains("=") &&
                    (lower.contains("app_") || lower.contains("db_") ||
                            lower.contains("secret") || lower.contains("key") ||
                            lower.contains("password") || lower.contains("token") ||
                            // Qualquer linha no formato KEY=VALUE
                            body.matches("(?s).*[A-Z_]+=.+.*"));
        }

        // ── SQL dumps ─────────────────────────────────────────────────────────
        if (lowerPath.endsWith(".sql")) {
            return lower.contains("insert into") || lower.contains("create table") ||
                    lower.contains("drop table")  || lower.contains("alter table");
        }

        // ── Git ───────────────────────────────────────────────────────────────
        if (lowerPath.contains(".git")) {
            return lower.contains("[core]") || lower.contains("ref:") ||
                    lower.contains("repositoryformatversion");
        }

        // ── PHP config files ──────────────────────────────────────────────────
        if (lowerPath.endsWith(".php")) {
            return lower.contains("<?php") ||
                    lower.contains("define(") ||
                    lower.contains("$db_");
        }

        // ── YAML / Properties ─────────────────────────────────────────────────
        if (lowerPath.endsWith(".yml") || lowerPath.endsWith(".yaml") ||
                lowerPath.endsWith(".properties")) {
            return body.contains(":") &&
                    (lower.contains("datasource") || lower.contains("database") ||
                            lower.contains("password") || lower.contains("secret") ||
                            lower.contains("spring") || lower.contains("server.port"));
        }

        // ── crossdomain.xml / clientaccesspolicy.xml ─────────────────────────
        // Ser o arquivo de verdade NAO basta aqui: politica de dominio e PUBLICA
        // por natureza, como o robots.txt. Achar uma restrita a dominios nomeados
        // nao e exposicao — e a configuracao correta, e reportar isso como
        // "arquivo sensivel exposto" e erro de categoria.
        //
        // Caso real: brunoacabamentos.com.br (loja Nuvemshop) servia uma politica
        // liberando so *.tiendanube.com, *.nuvemshop.com.br e uma distribuicao
        // CloudFront nominal — arquivo colocado pela plataforma, sem nada a corrigir.
        //
        // So vira finding quando a politica de fato libera demais.
        if (lowerPath.endsWith(".xml")) {
            boolean ehPolitica = lower.contains("cross-domain-policy") ||
                    lower.contains("cross-domain-access") ||
                    lower.contains("clientaccesspolicy");
            return ehPolitica && politicaPermissiva(body);
        }

        // ── .htpasswd ─────────────────────────────────────────────────────────
        if (lowerPath.contains(".htpasswd")) {
            // htpasswd contém user:hash (bcrypt, MD5, etc.)
            return body.matches("(?s).*\\w+:\\$.*");
        }

        // ── .htaccess ─────────────────────────────────────────────────────────
        if (lowerPath.contains(".htaccess")) {
            return lower.contains("rewriterule") || lower.contains("allow from") ||
                    lower.contains("deny from")   || lower.contains("authtype");
        }

        // ── server-status (Apache) ────────────────────────────────────────────
        if (lowerPath.contains("server-status")) {
            return lower.contains("apache") && lower.contains("server status");
        }

        // ── .bak (backups de PHP/config, ex: wp-config.php.bak) ──────────────
        // Não termina com .php portanto não é capturado pelo check anterior.
        // Backup real contém PHP ou pares KEY=VALUE de credenciais.
        if (lowerPath.endsWith(".bak")) {
            return lower.contains("<?php")  || lower.contains("define(") ||
                   lower.contains("db_")    || lower.contains("database") ||
                   (body.contains("=") && body.matches("(?s).*[A-Z_]+=.+.*"));
        }

        // ── .zip / compactados ─────────────────────────────────────────────────
        // Zip real começa com magic bytes "PK" (0x50 0x4B).
        // Evita falso positivo quando servidor devolve 200+text/plain para path inexistente.
        if (lowerPath.endsWith(".zip")    || lowerPath.endsWith(".tar.gz") ||
                lowerPath.endsWith(".tgz")) {
            return body.startsWith("PK") ||
                   contentType.contains("application/zip") ||
                   contentType.contains("application/octet-stream") ||
                   contentType.contains("application/x-tar");
        }

        // ── .log (Laravel e outros frameworks) ─────────────────────────────────
        // Laravel: "[YYYY-MM-DD HH:MM:SS] env.LEVEL: mensagem"
        // Evita falso positivo com respostas de erro genéricas em texto plano.
        if (lowerPath.endsWith(".log")) {
            return lower.contains("local.error")      || lower.contains("production.error") ||
                   lower.contains("local.debug")      || lower.contains("local.info") ||
                   lower.contains("stack trace")       || lower.contains("exception in") ||
                   lower.contains("] local.")          || lower.contains("] production.");
        }

        // Nenhum check específico correspondeu — não reportar.
        // Preferimos falso negativo a falso positivo para arquivos sem padrão conhecido.
        return false;
    }


    /**
     * Corpo é texto legível, e não binário?
     *
     * O que separa o .env real do falso positivo: o real é ASCII/UTF-8 imprimível
     * (letras, {@code #}, {@code =}, acentos); o binário vem cheio de bytes que não
     * decodificam como UTF-8 (viram {@code U+FFFD}) e de caracteres de controle.
     *
     * Acento e {@code —} NÃO contam como suspeitos — o .env do frrodas tem
     * "Variáveis de Ambiente" com til e travessão, e é texto legítimo. Só contam o
     * caractere-substituto e os controles C0 fora de tab/newline/CR.
     *
     * Texto de config real fica perto de 0% de suspeitos; binário estoura fácil os
     * 30%. O corte em 10% deixa margem enorme para os dois lados — a intenção é não
     * derrubar um arquivo real com um byte estranho isolado.
     */
    /**
     * A política de domínio libera além do que deveria?
     *
     * O que torna um crossdomain.xml perigoso não é existir, é o escopo: com
     * {@code domain="*"} qualquer site podia, via Flash, fazer requisição
     * autenticada em nome do visitante e ler a resposta. Política restrita a
     * domínios nomeados não tem esse problema.
     */
    boolean politicaPermissiva(String body) {
        Matcher dominios = ATRIBUTO_DOMINIO.matcher(body);
        while (dominios.find()) {
            if (escopoAmplo(dominios.group(1))) return true;
        }
        Matcher uris = ATRIBUTO_URI.matcher(body);
        while (uris.find()) {
            String uri = uris.group(1).trim();
            if (uri.equals("*") || uri.equals("http://*") || uri.equals("https://*")) return true;
        }
        return HEADERS_CURINGA.matcher(body).find() || SECURE_FALSE.matcher(body).find();
    }

    /** Domínio confiado abrange gente demais? */
    private boolean escopoAmplo(String dominio) {
        String d = dominio.trim().toLowerCase(Locale.ROOT);
        if (d.equals("*")) return true;
        if (!d.startsWith("*.")) return false;
        return HOSPEDAGEM_COMPARTILHADA.contains(d.substring(2));
    }

    boolean looksLikeText(String body) {
        if (body.isEmpty()) return false;
        int amostra   = Math.min(body.length(), 2000);
        int suspeitos = 0;
        for (int i = 0; i < amostra; i++) {
            char c = body.charAt(i);
            boolean controle = c < 0x20 && c != '\t' && c != '\n' && c != '\r';
            if (c == '�' || controle) suspeitos++;
        }
        return (double) suspeitos / amostra < 0.10;
    }

    private String extractBase(String url) {
        try {
            URI uri    = URI.create(url);
            String scheme = uri.getScheme();
            String host   = uri.getHost();
            int    port   = uri.getPort();
            if (port > 0 && port != 80 && port != 443)
                return scheme + "://" + host + ":" + port;
            return scheme + "://" + host;
        } catch (Exception e) {
            return null;
        }
    }

    private record FileTarget(String path, String severity) {}
}
