namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Sharpen;

/*
 * Callback interface for generators that produce a stream to be informed when the stream has been
 * closed by the client.
 */
internal partial interface IStreamGenerator {
	/*
	 * Signal that the stream has been closed.
	 */
	void Close();
}

internal sealed class IStreamGeneratorLambda(System.Action body) : IStreamGenerator {
	public void Close() {
		body();
	}
}
