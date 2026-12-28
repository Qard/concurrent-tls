require "spec"
require "file_utils"
require "../src/concurrent-tls"
require "../src/concurrent-tls/socket_ext"

module TLSTestHelper
  record CertBundle, dir : String, cert_path : String, key_path : String do
    def cleanup : Nil
      FileUtils.rm_rf(@dir)
    end

    def server_context : OpenSSL::SSL::Context::Server
      ctx = OpenSSL::SSL::Context::Server.new
      ctx.certificate_chain = @cert_path
      ctx.private_key = @key_path
      ctx
    end

    def client_context : OpenSSL::SSL::Context::Client
      ctx = OpenSSL::SSL::Context::Client.new
      ctx.ca_certificates = @cert_path
      ctx
    end
  end

  def self.generate_cert : CertBundle
    dir = File.tempname("concurrent-tls", "certs")
    Dir.mkdir(dir)
    cert = File.join(dir, "server.crt")
    key = File.join(dir, "server.key")
    ext = File.join(dir, "ext.cnf")
    File.write(ext, <<-CONF)
      [req]
      distinguished_name = dn
      x509_extensions = v3_req
      prompt = no
      [dn]
      CN = localhost
      [v3_req]
      subjectAltName = DNS:localhost,IP:127.0.0.1
    CONF

    status = Process.run(
      "openssl",
      ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-keyout", key, "-out", cert, "-config", ext],
      output: Process::Redirect::Close,
      error: Process::Redirect::Close,
    )
    raise "openssl failed to generate test certificate" unless status.success?
    CertBundle.new(dir, cert, key)
  end
end
