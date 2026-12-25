# A Ruby (JRuby) legacy extension (UG-19): a proxy listener that tags
# requests with a header from a file beside it, and drops GET /drop. Loaded
# by ext_host's ruby_extension_* tests.
require 'java'
require 'wp_helper'

java_import 'burp.IBurpExtender'
java_import 'burp.IProxyListener'
java_import 'burp.IInterceptedProxyMessage'

class BurpExtender
  include IBurpExtender, IProxyListener

  def registerExtenderCallbacks(callbacks)
    @helpers = callbacks.getHelpers
    callbacks.setExtensionName('Ruby proxy listener')
    callbacks.registerProxyListener(self)
    callbacks.printOutput('ruby listener registered')
  end

  def processProxyMessage(is_request, message)
    return unless is_request
    info = message.getMessageInfo
    raw = @helpers.bytesToString(info.getRequest)
    if raw.start_with?('GET /drop')
      message.setInterceptAction(IInterceptedProxyMessage::ACTION_DROP)
      return
    end
    info.setRequest(@helpers.stringToBytes(raw.sub("\r\n", "\r\n#{WpHelper.header}\r\n")))
  end
end
