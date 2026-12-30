namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPbeSecretKeyDecryptorBuilder {
	PbeSecretKeyDecryptor Build(char[] passphrase);
}

public sealed class IPbeSecretKeyDecryptorBuilderLambda(System.Func<char[], PbeSecretKeyDecryptor> body) : IPbeSecretKeyDecryptorBuilder {
	public PbeSecretKeyDecryptor Build(char[] a0) {
		return body(a0);
	}
}
