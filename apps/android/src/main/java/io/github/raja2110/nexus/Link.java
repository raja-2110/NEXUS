package io.github.raja2110.nexus;

import java.net.URI;
import java.util.Locale;

final class Link {
    static String inspect(String input) {
        String invalid = "Enter one complete HTTP or HTTPS link with a valid host. Check the spelling and remove surrounding text.";
        if (input == null || input.length() > 8192) return invalid;
        try {
            URI uri = new URI(input.trim()).parseServerAuthority();
            String host = uri.getHost();
            boolean http = "http".equalsIgnoreCase(uri.getScheme());
            if (host == null || (!http && !"https".equalsIgnoreCase(uri.getScheme()))
                    || uri.getPort() > 65535 || uri.getPort() == 0) return invalid;
            host = host.toLowerCase(Locale.ROOT);
            StringBuilder flags = new StringBuilder();
            java.util.regex.Matcher named = java.util.regex.Pattern.compile(
                "^/+(?:www\\.)?((?:google|microsoft|paypal|apple|amazon|github)\\.com)(?:/|$)",
                java.util.regex.Pattern.CASE_INSENSITIVE).matcher(uri.getPath());
            if (named.find()) {
                String domain = named.group(1).toLowerCase(Locale.ROOT);
                String destination = host.endsWith(".") ? host.substring(0, host.length()-1) : host;
                if (!destination.equals(domain) && !destination.endsWith("." + domain))
                    flags.append("• A familiar domain appears in the path. Check the actual destination above.\n");
            }
            if (http) flags.append("• HTTP leaves traffic unencrypted.\n");
            if (uri.getRawUserInfo() != null) flags.append("• Text before @ can disguise the destination.\n");
            if (host.matches("(?:.*\\.)?(?:google|microsoft|paypal|apple|amazon|github)\\.com\\.[^.]+\\..+"))
                flags.append("• A familiar name appears before the actual domain. Check the ending carefully.\n");
            if (host.contains(":") || host.matches("[0-9.]+"))
                flags.append("• Numeric address. Verify who operates it.\n");
            if (("." + host).contains(".xn--"))
                flags.append("• Encoded international name. Check for similar letters.\n");
            if (host.split("\\.").length >= 5)
                flags.append("• Several subdomains. Check the ending carefully.\n");
            if (uri.getPort() > 0 && uri.getPort() != (http ? 80 : 443))
                flags.append("• Unusual network port. Confirm it with the operator.\n");
            return "Destination\n" + host + "\n\n" + (flags.length() == 0
                ? "No listed warning signs found. This does not establish safety." : flags.toString());
        } catch (java.net.URISyntaxException ex) {
            return invalid;
        }
    }
}
