namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * Callback interface for generators that produce a stream to be informed when the stream has been
 * closed by the client.
 */
public partial interface IStreamGenerator {
	/*
	 * Signal that the stream has been closed.
	 */
	void Close();
}

public sealed class IStreamGeneratorLambda(System.Action body) : IStreamGenerator {
	public void Close() {
		body();
	}
}
