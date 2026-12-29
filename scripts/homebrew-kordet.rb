# Homebrew Formula template for Kordet CLI (Community Edition, AGPL-3.0-only).
class Kordet < Formula
  desc "Resumable, zero-knowledge encrypted 2 TB+ file transfers over BYO Cloudflare R2 / S3"
  homepage "https://github.com/dcryptoniun/kordet"
  url "https://github.com/dcryptoniun/kordet/archive/refs/tags/v0.1.0.tar.gz"
  license "AGPL-3.0-only"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args(path: "crates/kordet-cli")
  end

  test do
    assert_match "kordet", shell_output("#{bin}/kordet --version")
  end
end
