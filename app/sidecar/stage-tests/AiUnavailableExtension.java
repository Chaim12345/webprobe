// M4 row 3 (#612): ai().isEnabled() is false, and ai().prompt().execute(..)
// throws PromptException("AI is not available in WebProbe") for every
// overload, not UnsupportedOperationException.
// A purpose-built test extension, not evidence of unmodified BApp parity.
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.ai.chat.Message;
import burp.api.montoya.ai.chat.PromptException;
import burp.api.montoya.ai.chat.PromptOptions;

public class AiUnavailableExtension implements BurpExtension {
    private static void check(boolean ok, String message) {
        if (!ok) throw new AssertionError(message);
    }

    private interface Call { void run() throws Exception; }

    private static void refused(String what, Call call) {
        try {
            call.run();
            throw new AssertionError(what + " should have been refused");
        } catch (PromptException e) {
            check("AI is not available in WebProbe".equals(e.getMessage()), what + " message: " + e.getMessage());
        } catch (AssertionError e) {
            throw e;
        } catch (Exception e) {
            throw new AssertionError(what + " threw " + e);
        }
    }

    @Override
    public void initialize(MontoyaApi api) {
        check(!api.ai().isEnabled(), "AI is switched off");
        var prompt = api.ai().prompt();
        check(prompt != null, "prompt() answers");
        refused("execute(String...)", () -> prompt.execute("hello"));
        refused("execute(PromptOptions, String...)", () -> prompt.execute(PromptOptions.promptOptions(), "hello"));
        refused("execute(Message...)", () -> prompt.execute(Message.systemMessage("hi"), Message.userMessage("hello")));
        refused("execute(PromptOptions, Message...)", () -> prompt.execute(PromptOptions.promptOptions(), Message.userMessage("hello")));
        api.logging().logToError("ai unavailable regression passed");
    }
}
