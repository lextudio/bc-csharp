namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PaddingPacket = Org.BouncyCastle.Bcpg.PaddingPacket;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/*
 * The PGPPadding contains random data, and can be used to defend against traffic analysis on version 2 SEIPD messages
 * and Transferable Public Keys.
 * <p>
 * Such a padding packet MUST be ignored when received.
 */
public partial class PgpPadding {
	private PaddingPacket p;

	/*
	 * Minimum random padding length in octets.
	 * Chosen totally arbitrarily.
	 */
	public const int MIN_PADDING_LEN = 16;

	/*
	 * Maximum random padding length.
	 * Chosen somewhat arbitrarily, as SSH also uses max 255 bytes for random padding.
	 *
	 * @see <a href="https://www.rfc-editor.org/rfc/rfc4253.html#section-6">
	 *     rfc4253 - Binary Packet Protocol</a>
	 */
	public const int MAX_PADDING_LEN = 255;

	/*
	 * Default constructor.
	 *
	 * @param in packet input stream
	 * @throws IOException
	 */
	public PgpPadding(BcpgInputStream @in) {
		Packet packet = @in.ReadPacket();
		if (!(packet is PaddingPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		p = (PaddingPacket)packet;
	}

	/*
	 * Generate a new, random {@link PGPPadding} object.
	 * The padding consists of n random bytes, where n is a number between (inclusive) {@link #MIN_PADDING_LEN}
	 * and {@link #MAX_PADDING_LEN}.
	 */
	public PgpPadding() : this(CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Generate a new, random {@link PGPPadding} object.
	 * The padding consists of n random bytes, where n is a number between (inclusive) {@link #MIN_PADDING_LEN}
	 * and {@link #MAX_PADDING_LEN}.
	 *
	 * @param random random number generator instance
	 */
	public PgpPadding(SecureRandom random) : this(MIN_PADDING_LEN + random.NextInt(MAX_PADDING_LEN - MIN_PADDING_LEN + 1), random) {
	}

	/*
	 * Generate a new, random {@link PGPPadding} object.
	 * The padding consists of <pre>len</pre> random bytes.
	 */
	public PgpPadding(int len) : this(len, CryptoServicesRegistrar.GetSecureRandom()) {
	}

	/*
	 * Generate a new, random {@link PGPPadding} object.
	 * The padding consists of <pre>len</pre> random bytes.
	 *
	 * @param len number of random octets
	 * @param random random number generator instance
	 */
	public PgpPadding(int len, SecureRandom random) {
		this.p = new PaddingPacket(len, CryptoServicesRegistrar.GetSecureRandom(random));
	}

	/*
	 * Return the padding octets as a byte array.
	 * @return padding octets
	 */
	public virtual byte[] GetPadding() {
		return p.GetPadding();
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream pOut = BcpgOutputStream.Wrap(outStream_);
		p.Encode(pOut);
	}

	public virtual byte[] GetEncoded() {
		return GetEncoded(PacketFormat.Roundtrip);
	}

	public virtual byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}
}
