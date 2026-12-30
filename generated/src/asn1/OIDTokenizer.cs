namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Class for breaking up an OID into it's component tokens, ala
 * java.util.StringTokenizer. We need this class as some of the
 * lightweight Java environment don't support classes like
 * StringTokenizer.
 *
 * @deprecated Will be removed
 */
public partial class OidTokenizer {
	private string oid;

	private int index;

	/*
	 * Base constructor.
	 *
	 * @param oid the string representation of the OID.
	 */
	public OidTokenizer(string oid) {
		this.oid = oid;
		this.index = 0;
	}

	/*
	 * Return whether or not there are more tokens in this tokenizer.
	 *
	 * @return true if there are more tokens, false otherwise.
	 */
	public virtual bool HasMoreTokens {
		get {
			return (index != -1);
		}
	}

	/*
	 * Return the next token in the underlying String.
	 *
	 * @return the next token.
	 */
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
