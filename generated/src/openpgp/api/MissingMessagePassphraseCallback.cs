namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;

public partial interface IMissingMessagePassphraseCallback {
	/// <summary>
	/// Return a passphrase for message decryption.
	/// Returning null means, that no passphrase is available and decryption is aborted.
	/// </summary>
	/// <value>passphrase</value>
	char[] MessagePassphrase { get; }
}

public sealed class IMissingMessagePassphraseCallbackLambda(System.Func<char[]> body) : IMissingMessagePassphraseCallback {
	public char[] MessagePassphrase {
		get {
			return body();
		}
	}
}
