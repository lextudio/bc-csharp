namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

public partial class PgpSessionKey {
	private static readonly Pattern ASCII_ENCODING_PATTERN = Pattern.Compile("(\\d{1,3}):([0-9A-Fa-f]+)");

	private readonly int algorithm;

	private readonly byte[] sessionKey;

	public PgpSessionKey(int algorithm, byte[] sessionKey) {
		this.algorithm = algorithm;
		this.sessionKey = sessionKey;
	}

	public virtual int Algorithm {
		get {
			return algorithm;
		}
	}

	public virtual byte[] Key {
		get {
			return Arrays.Clone(sessionKey);
		}
	}

	public override string ToString() {
		// NOTE: Avoid disclosing the sessionKey value.
		string sessionKeyHashCode = Integer.ToHexString(JavaSystem.IdentityHashCode(sessionKey));
		return algorithm + ":" + sessionKey.GetType().GetName() + "@" + sessionKeyHashCode;
	}

	public static PgpSessionKey FromAsciiRepresentation(string ascii) {
		Matcher matcher = ASCII_ENCODING_PATTERN.Matcher(Strings.Chars(ascii));
		if (!matcher.Matches()) {
			throw new System.ArgumentException("Provided ascii encoding does not match expected format <algo-num>:<hex-key>");
		}
		string alg = matcher.Group(1);
		string hexKey = matcher.Group(2);
		return new PgpSessionKey(Integer.ParseInt(alg), Hex.Decode(hexKey));
	}
}
