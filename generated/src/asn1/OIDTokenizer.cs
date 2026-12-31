namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Class for breaking up an OID into it's component tokens, ala
/// java.util.StringTokenizer. We need this class as some of the
/// lightweight Java environment don't support classes like
/// StringTokenizer.
/// </summary>
/// <remarks>Deprecated. Will be removed</remarks>
public partial class OidTokenizer {
	private string oid;

	private int index;

	/// <summary>Base constructor.</summary>
	/// <param name="oid">the string representation of the OID.</param>
	public OidTokenizer(string oid) {
		this.oid = oid;
		this.index = 0;
	}

	/// <summary>Return whether or not there are more tokens in this tokenizer.</summary>
	/// <returns>true if there are more tokens, false otherwise.</returns>
	public virtual bool HasMoreTokens {
		get {
			return (index != -1);
		}
	}

	/// <summary>Return the next token in the underlying String.</summary>
	/// <returns>the next token.</returns>
	public virtual string NextToken() {
		if (index == -1) {
			return null;
		}
		string token;
		int end = oid.IndexOfOrdinal('.', index);
		if (end == -1) {
			token = oid.Substring(index);
			index = -1;
			return token;
		}
		token = oid.SubstringTo(index, end);
		index = end + 1;
		return token;
	}
}
