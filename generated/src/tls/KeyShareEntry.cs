namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

public partial class KeyShareEntry {
	private static bool CheckKeyExchangeLength(int length) {
		return 0 < length && length < (1 << 16);
	}

	protected readonly int namedGroup;

	protected readonly byte[] keyExchange;

	/*
	 * @param namedGroup
	 *            {@link NamedGroup}
	 * @param keyExchange
	 */
	public KeyShareEntry(int namedGroup, byte[] keyExchange) {
		if (!TlsUtilities.IsValidUint16(namedGroup)) {
			throw new System.ArgumentException("'namedGroup' should be a uint16");
		}
		if (null == keyExchange) {
			throw new System.ArgumentNullException(null, "'keyExchange' cannot be null");
		}
		if (!CheckKeyExchangeLength(keyExchange.Length)) {
			throw new System.ArgumentException("'keyExchange' must have length from 1 to (2^16 - 1)");
		}
		this.namedGroup = namedGroup;
		this.keyExchange = keyExchange;
	}

	/*
	 * @return {@link NamedGroup}
	 */
	public virtual int NamedGroup {
		get {
			return namedGroup;
		}
	}

	public virtual byte[] KeyExchange {
		get {
			return keyExchange;
		}
	}

	/*
	 * Encode this {@link KeyShareEntry} to an {@link OutputStream}.
	 *
	 * @param output the {@link OutputStream} to encode to.
	 * @throws IOException
	 */
	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteUint16(NamedGroup, output_);
		TlsUtilities.WriteOpaque16(KeyExchange, output_);
	}

	/*
	 * Parse a {@link KeyShareEntry} from an {@link InputStream}.
	 *
	 * @param input the {@link InputStream} to parse from.
	 * @return a {@link KeyShareEntry} object.
	 * @throws IOException
	 */
	public static KeyShareEntry Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		int namedGroup = TlsUtilities.ReadUint16(input_);
		byte[] keyExchange = TlsUtilities.ReadOpaque16(input_, 1);
		return new KeyShareEntry(namedGroup, keyExchange);
	}
}
