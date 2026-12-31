namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Callback interface for generators that produce a stream to be informed when the stream has been
/// closed by the client.
/// </summary>
public partial interface IStreamGenerator {
	/// <summary>Signal that the stream has been closed.</summary>
	void Close();
}

public sealed class IStreamGeneratorLambda(System.Action body) : IStreamGenerator {
	public void Close() {
		body();
	}
}
