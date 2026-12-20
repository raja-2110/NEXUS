package io.github.raja2110.nexus;
class Check {
    public static void main(String[] args) {
        String r = Link.inspect("http://bank.test@127.0.0.1:1234/path?secret");
        assert r.contains("127.0.0.1") && r.contains("before @") && r.contains("unencrypted");
        assert !r.contains("bank.test") && !r.contains("secret");
        assert Link.inspect("https://example.org").contains("does not establish safety");
        assert Link.inspect("javascript:alert(1)").startsWith("Enter");
        assert Link.inspect("https://xn--bcher-kva.example").contains("international");
        assert Link.inspect("https://example.org:99999").startsWith("Enter");
        assert Link.inspect("https://google.com.example.org").contains("familiar name");
        assert !Link.inspect("https://www.google.com").contains("familiar name");
        assert !Link.inspect("https://www.google.com.au").contains("familiar name");
        String path = Link.inspect("https://example.org/paypal%2Ecom/private?token");
        assert path.contains("in the path") && !path.contains("private") && !path.contains("token");
        assert !Link.inspect("https://www.paypal.com/paypal.com").contains("in the path");
        assert !Link.inspect("https://example.org/paypal.com.au").contains("in the path");
        assert Link.inspect(null).startsWith("Enter");
    }
}
