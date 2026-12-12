using System.Diagnostics;
using System.Security.Cryptography;
using Bedplate.Crypto;

static void Require(bool good, string description)
{
    if (!good) throw new InvalidOperationException(description);
}

using var kem = MlKem768.GenerateKeyPair();
var (ciphertext, expected) = MlKem768.Encapsulate(kem.ExportPublicKey());
using (expected)
using (var recovered = kem.Decapsulate(ciphertext))
{
    var a = expected.Export();
    var b = recovered.Export();
    Require(CryptographicOperations.FixedTimeEquals(a, b), "KEM round trip");
    CryptographicOperations.ZeroMemory(a);
    CryptographicOperations.ZeroMemory(b);
}
kem.Dispose();
try
{
    _ = kem.ExportPublicKey();
    throw new InvalidOperationException("closed handle was accepted");
}
catch (ObjectDisposedException) { }

using var signing = MlDsa65.GenerateKeyPair();
var key = signing.ExportPublicKey();
var message = "Bedplate .NET interoperability"u8.ToArray();
var signature = signing.Sign(message);
Require(MlDsa65.Verify(key, message, signature), "signature round trip");
Require(!MlDsa65.Verify(key, "modified"u8, signature), "signature authentication");

var cli = Environment.GetEnvironmentVariable("BPCRYPTO_BIN");
if (!string.IsNullOrEmpty(cli))
{
    var directory = Directory.CreateTempSubdirectory("bedplate-dotnet-");
    try
    {
        string PathOf(string name) => Path.Combine(directory.FullName, name);
        void Run(params string[] args)
        {
            var info = new ProcessStartInfo(cli) { WorkingDirectory = directory.FullName, UseShellExecute = false };
            foreach (var arg in args) info.ArgumentList.Add(arg);
            using var child = Process.Start(info) ?? throw new InvalidOperationException("CLI failed to start");
            child.WaitForExit();
            Require(child.ExitCode == 0, "CLI returned failure");
        }
        File.WriteAllBytes(PathOf("message"), message);
        File.WriteAllBytes(PathOf("dotnet.raw"), key);
        File.WriteAllBytes(PathOf("dotnet.sig"), signature);
        Run("verify", "message", "--key", "dotnet.raw", "--signature", "dotnet.sig");
        Run("key", "generate", "--algorithm", "ml-dsa-65", "--public-out", "rust.raw", "--secret-out", "rust.der");
        Run("sign", "message", "--key", "rust.der", "--output", "rust.sig");
        Require(MlDsa65.Verify(File.ReadAllBytes(PathOf("rust.raw")), message,
            File.ReadAllBytes(PathOf("rust.sig"))), "Rust to .NET verification");
    }
    finally { directory.Delete(recursive: true); }
}
Console.WriteLine("Bedplate .NET tests passed.");
