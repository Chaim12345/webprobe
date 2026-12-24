// #1856: a Collaborator client restored by its secret key after a reload
// gets the interactions of the payloads it made before. Logs one "restore"
// line per result. Compiled by the ext_host tests.

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.SecretKey;

public class CollaboratorRestoreExtension implements BurpExtension {
    @Override
    public void initialize(MontoyaApi api) {
        api.extension().setName("Collaborator restore");
        var data = api.persistence().extensionData();
        String secret = data.getString("secret");
        if (secret == null) {
            CollaboratorClient client = api.collaborator().createClient();
            client.generatePayload("first");
            client.generatePayload();
            api.collaborator().createClient().generatePayload("someone else's");
            data.setString("secret", client.getSecretKey().toString());
            api.logging().logToOutput("restore made");
        } else {
            CollaboratorClient client = api.collaborator().restoreClient(SecretKey.secretKey(secret));
            for (Interaction i : client.getAllInteractions())
                api.logging().logToOutput("restore " + i.id() + " " + i.customData().orElse("-")
                        + " " + i.clientIp().getHostAddress() + " " + i.clientPort());
            api.logging().logToOutput("restore filtered " + client.getInteractions(
                    (server, i) -> server.address().equals("oast.test") && i.id().toString().equals("pay2")).size());
            api.logging().logToOutput("restore keys " + data.childObjectKeys());
        }
        api.logging().logToOutput("restore end");
    }
}
