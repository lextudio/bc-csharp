namespace Org.BouncyCastle.Crypto.Signers.Xmss;

using Org.BouncyCastle.Sharpen;

/// <summary>A registered parameter set identifier, and the name it is registered under.</summary>
/// <remarks>
/// <para>
/// The three tables that hold them - <see cref="WotsPlusOid"/>, <see cref="DefaultXmssOid"/> and
/// <see cref="DefaultXmssmtOid"/> - differ in what they are keyed by and in nothing else, so what a
/// parameter set identifier is lives here rather than three times over: the pair of fields, how they
/// are read, and the key each table looks its entries up by. That key had been written out
/// separately in each of the three, with the separator and the order of the parts agreeing between
/// them only because each was typed to match, and a table keyed differently from the one whose
/// parameters it is describing fails no compiler and answers null. Written as one, WOTS+'s key is
/// the whole of it, XMSS's is that key and a tree height, and XMSS^MT's is that key and a layer
/// count, which is what the parameter sets actually are.
/// </para><para>
/// This was an interface with the two accessors on it and no implementation, which every one of the
/// three then supplied, identically.
/// </para>
/// </remarks>
internal abstract partial class XmssOid {
	/// <summary>The identifier itself, as registered.</summary>
	private readonly int oid;

	/// <summary>The name the parameter set is registered under.</summary>
	private readonly string stringRepresentation;

	internal XmssOid(int oid, string stringRepresentation) {
		this.oid = oid;
		this.stringRepresentation = stringRepresentation;
	}

	public virtual int GetOid() {
		return oid;
	}

	public override string ToString() {
		return stringRepresentation;
	}

	/// <summary>The WOTS+ half of a lookup key, and the whole of one for the WOTS+ table.</summary>
	internal static string CreateKey(string algorithmName, int digestSize, int winternitzParameter, int len) {
		return algorithmName + "-" + digestSize + "-" + winternitzParameter + "-" + len;
	}

	/// <summary>An XMSS lookup key: the WOTS+ parameters of its one-time keys, and the height of its tree.</summary>
	internal static string CreateKey(string algorithmName, int digestSize, int winternitzParameter, int len, int height) {
		return CreateKey(algorithmName, digestSize, winternitzParameter, len) + "-" + height;
	}

	/// <summary>
	/// An XMSS^MT lookup key: an XMSS key, and the number of layers the total height is divided
	/// into.
	/// </summary>
	internal static string CreateKey(string algorithmName, int digestSize, int winternitzParameter, int len, int height, int layers) {
		return CreateKey(algorithmName, digestSize, winternitzParameter, len, height) + "-" + layers;
	}
}
