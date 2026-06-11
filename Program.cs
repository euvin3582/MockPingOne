var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();

app.MapGet("/sso/TXS/2.0/2/{tokenId}", (string tokenId, HttpRequest request) =>
{
    Console.WriteLine($"[MockPingOne] Request: tokenId={tokenId} at {DateTime.Now:HH:mm:ss}");

    var response = string.Join("\r\n", new[]
    {
        "pingone.saas.id=mock-local-test",
        "pingone.idp.id=MockLocal",
        "pingone.subject.from.idp=PROD\\jose.euvin",
        "glempid=jose.euvin",
        "ApplicationName=CEP",
        "pingone.nameid.format=urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
        "mail=Jose.Euvin@adaptiveprocessing.com",
        "ActionTag=Home",
        "SiteCode=CPC",
        "pingone.nameid.qualifier=",
        "ClaimNumber=",
        "pingone.assertion.id=_mock-assertion-id",
        "sn=Euvin",
        "pingone.subject=PROD\\jose.euvin",
        "givenname=Jose",
        "pingone.authninstant=" + DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        "pingone.authn.context=urn:oasis:names:tc:SAML:2.0:ac:classes:Password"
    });

    return Results.Text(response, "text/plain");
});

app.MapGet("/health", () => "MockPingOne is running");

app.Run();
