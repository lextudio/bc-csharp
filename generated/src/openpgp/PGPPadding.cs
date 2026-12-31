namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PaddingPacket = Org.BouncyCastle.Bcpg.PaddingPacket;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

/// <summary>
/// The PGPPadding contains random data, and can be used to defend against traffic analysis on version 2 SEIPD messages
/// and Transferable Public Keys.
/// </summary>
/// <remarks>Such a padding packet MUST be ignored when received.</remarks>
public partial class PgpPadding {
	private PaddingPacket p;

	/// <summary>
	/// Minimum random padding length in octets.
	/// Chosen totally arbitrarily.
	/// </summary>
	public const int MinPaddingLen = 16;

	/// <summary>
	/// Maximum random padding length.
	/// Chosen somewhat arbitrarily, as SSH also uses max 255 bytes for random padding.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc4253.html#section-6"/>
	public const int MaxPaddingLen = 255;

	/// <summary>Default constructor.</summary>
	/// <param name="in">packet input stream</param>
	/// <remarks>Throws <c>IOException</c></remarks>
	public PgpPadding(BcpgInputStream @in) {
		Packet packet = @in.ReadPacket();
		if (!(packet is PaddingPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		p = (PaddingPacket)packet;
	}

	/// <summary>
	/// Generate a new, random <see cref="PgpPadding"/> object.
	/// The padding consists of n random bytes, where n is a number between (inclusive) <see cref="PgpPadding.MinPaddingLen"/>
	/// and <see cref="PgpPadding.MaxPaddingLen"/>.
	/// </summary>
	public PgpPadding() : this(CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>
	/// Generate a new, random <see cref="PgpPadding"/> object.
	/// The padding consists of n random bytes, where n is a number between (inclusive) <see cref="PgpPadding.MinPaddingLen"/>
	/// and <see cref="PgpPadding.MaxPaddingLen"/>.
	/// </summary>
	/// <param name="random">random number generator instance</param>
	public PgpPadding(SecureRandom random) : this(MinPaddingLen + random.NextInt(MaxPaddingLen - MinPaddingLen + 1), random) {
	}

	/// <summary>
	/// Generate a new, random <see cref="PgpPadding"/> object.
	/// The padding consists of
	/// </summary>
	/// <remarks><code>len</code> random bytes.</remarks>
	public PgpPadding(int len) : this(len, CryptoServicesRegistrar.SecureRandom) {
	}

	/// <summary>
	/// Generate a new, random <see cref="PgpPadding"/> object.
	/// The padding consists of
	/// </summary>
	/// <param name="len">number of random octets</param>
	/// <param name="random">random number generator instance</param>
	/// <remarks><code>len</code> random bytes.</remarks>
	public PgpPadding(int len, SecureRandom random) {
		this.p = new PaddingPacket(len, CryptoServicesRegistrar.GetSecureRandom(random));
	}

	/// <summary>Return the padding octets as a byte array.</summary>
	/// <value>padding octets</value>
	public virtual byte[] Padding {
		get {
			return p.Padding;
		}
	}

	public virtual void Encode(System.IO.Stream outStream) {
		OutputStream outStream_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStream);
		BcpgOutputStream pOut = BcpgOutputStream.Wrap(outStream_);
		p.Encode(pOut);
	}

	public virtual byte[] Encoded {
		get {
			return GetEncoded(PacketFormat.Roundtrip);
		}
	}

	public virtual byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		Encode(pOut);
		pOut.Close();
		return bOut.ToByteArray();
	}
}
