class McpwardenGate < Formula
  desc "Policy gateway for the Model Context Protocol: tool pinning, least privilege, egress allowlist, approvals, and audit log"
  homepage "https://www.a043.xyz/mcpwarden"
  url "https://files.pythonhosted.org/packages/source/m/mcpwarden_gate/mcpwarden_gate-1.1.1.tar.gz"
  # sha256 "REPLACE_WITH_ACTUAL_SHA256"
  version "1.1.1"
  license "MIT"

  depends_on "python@3.11"

  def install
    system Formula["python@3.11"].opt_bin/"pip3", "install",
           "--prefix=#{prefix}",
           "mcpwarden-gate==1.1.1"
  end

  def caveats
    <<~EOS
      mcpwarden-gate requires a gateway.toml configuration file.

      To create one, run:
        mcpwarden-gate init

      By default, gateway.toml is read from the current working directory.
      See https://www.a043.xyz/mcpwarden for full configuration reference.
    EOS
  end

  test do
    system "#{bin}/mcpwarden-gate", "--version"
  end
end
