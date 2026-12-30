namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial interface IPbeProtectionRemoverFactory {
	PbeSecretKeyDecryptor CreateDecryptor(string protection);
}

public sealed class IPbeProtectionRemoverFactoryLambda(System.Func<string, PbeSecretKeyDecryptor> body) : IPbeProtectionRemoverFactory {
	public PbeSecretKeyDecryptor CreateDecryptor(string a0) {
		return body(a0);
	}
}
