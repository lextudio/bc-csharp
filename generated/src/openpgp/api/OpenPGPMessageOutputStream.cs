namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using BcpgOutputStream = Org.BouncyCastle.Bcpg.BcpgOutputStream;
using PacketFormat = Org.BouncyCastle.Bcpg.PacketFormat;
using PaddingPacket = Org.BouncyCastle.Bcpg.PaddingPacket;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpPadding = Org.BouncyCastle.Bcpg.OpenPgp.PgpPadding;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureGenerator = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureGenerator;
using TeeOutputStream = Org.BouncyCastle.Utilities.IO.TeeOutputStream;

/// <summary>
/// Implementation of an <c>OutputStream</c> tailored to creating OpenPGP messages.
/// Since not all OpenPGP-related OutputStreams forward <see cref="OpenPgpMessageOutputStream.Close"/> calls, we need to keep track of nested streams
/// and close them in order.
/// This stream can create OpenPGP messages following the following EBNF (which is a subset of the EBNF defined in RFC9580):
/// </summary>
/// <remarks>
/// <list type="bullet">
///     <item><description>OpenPGP Message := ASCII-Armor(Optionally Encrypted Message) | Optionally Encrypted Message</description></item>
///     <item><description>Literal Message := LiteralDataPacket</description></item>
///     <item><description>Optionally Compressed Message := Literal Message |
///                                          CompressedDataPacket(Literal Message)</description></item>
///     <item><description>Optionally Signed Message := Optionally Compressed Message |
///                                      OnePassSignaturePacket + Optionally Signed Message + SignaturePacket</description></item>
///     <item><description>Optionally Padded Message := Optionally Signed Message | Optionally Signed Message + PaddingPacket</description></item>
///     <item><description>Encrypted Message := SEIPDv1(Optionally Padded Message) |
///                              SEIPDv2(Optionally Padded Message) |
///                              OED(Optionally Padded Message)</description></item>
///     <item><description>Optionally Encrypted Message := Optionally Padded Message | Encrypted Message</description></item>
/// </list>
/// Therefore, this stream is capable of creating a wide variety of OpenPGP message, from simply
/// LiteralDataPacket-wrapped plaintext over signed messages to encrypted, signed and padded messages.
/// The following considerations lead to why this particular subset was chosen:
/// <list type="bullet">
///     <item><description>An encrypted message is not distinguishable from randomness, so it makes no sense to compress it</description></item>
///     <item><description>Since signatures also consist of data which is not distinguishable from randomness,
///     it makes no sense to compress them either</description></item>
///     <item><description>Padding packets are used to prevent traffic analysis.
///     Since they contain random data, we do not compress them.
///     If a message is encrypted, we want to encrypt the padding packet to prevent an intermediate from stripping it</description></item>
///     <item><description>Since (v4) signatures leak some metadata about the message plaintext (the hash and the issuer),
///     for encrypted messages we always place signatures inside the encryption container (sign-then-encrypt)</description></item>
///     <item><description>Prefix-signed messages (where a SignaturePacket is prefixed to an OpenPGP message) are
///     inferior to One-Pass-Signed messages, so this stream cannot produce those.</description></item>
///     <item><description>Messages using the Cleartext-Signature Framework are "different enough" to deserve their own
///     message generator / stream.</description></item>
/// </list>
/// </remarks>
public partial class OpenPgpMessageOutputStream : OutputStream {
	// sink for the OpenPGP message
	private readonly OutputStream baseOut;

	// non-null
	private readonly OutputStream armorOut;

	// nullable
	private readonly OutputStream encodeOut;

	// non-null
	private readonly OutputStream encryptOut;

	// nullable
	private readonly OutputStream paddingOut;

	// nullable
	private readonly OutputStream signOut;

	// nullable
	private readonly OutputStream compressOut;

	// nullable
	private readonly OutputStream literalOut;

	// non-null
	// pipe plaintext data into this stream
	private readonly OutputStream plaintextOut;

	// non-null
	internal OpenPgpMessageOutputStream(OutputStream baseOut, OpenPgpMessageOutputStream.Builder builder) {
		this.baseOut = baseOut;
		OutputStream innermostOut = baseOut;
		// ASCII ARMOR
		if (builder.armorFactory != null) {
			armorOut = builder.armorFactory.Get(innermostOut);
			innermostOut = armorOut;
		}
		else {
			armorOut = null;
		}
		// BCPG (decide packet length encoding format)
		encodeOut = new BcpgOutputStream(innermostOut, PacketFormat.Current);
		innermostOut = encodeOut;
		// ENCRYPT
		if (builder.encryptionStreamFactory != null) {
			encryptOut = builder.encryptionStreamFactory.Get(innermostOut);
			innermostOut = encryptOut;
		}
		else {
			encryptOut = null;
		}
		// PADDING
		if (builder.paddingStreamFactory != null) {
			paddingOut = builder.paddingStreamFactory.Get(innermostOut);
			innermostOut = paddingOut;
		}
		else {
			paddingOut = null;
		}
		// SIGN
		if (builder.signatureStreamFactory != null) {
			signOut = builder.signatureStreamFactory.Get(innermostOut);
			// signOut does not forward write() calls down, so we do *not* set innermostOut to it
		}
		else {
			signOut = null;
		}
		// COMPRESS
		if (builder.compressionStreamFactory != null) {
			compressOut = builder.compressionStreamFactory.Get(innermostOut);
			innermostOut = compressOut;
		}
		else {
			compressOut = null;
		}
		// LITERAL DATA
		if (builder.literalDataStreamFactory == null) {
			throw new PgpException("Missing instructions for LiteralData encoding.");
		}
		literalOut = builder.literalDataStreamFactory.Get(innermostOut);
		if (signOut != null) {
			this.plaintextOut = new TeeOutputStream(literalOut, signOut);
		}
		else {
			this.plaintextOut = literalOut;
		}
	}

	public override void Write(int i) {
		plaintextOut.Write(i);
	}

	public override void Write(byte[] b) {
		Write(b, 0, b.Length);
	}

	public override void Write(byte[] b, int off, int len) {
		plaintextOut.Write(b, off, len);
	}

	public override void Flush() {
		literalOut.Flush();
		if (compressOut != null) {
			compressOut.Flush();
		}
		if (signOut != null) {
			signOut.Flush();
		}
		if (paddingOut != null) {
			paddingOut.Flush();
		}
		if (encryptOut != null) {
			encryptOut.Flush();
		}
		encodeOut.Flush();
		if (armorOut != null) {
			armorOut.Flush();
		}
		baseOut.Flush();
	}

	public override void Close() {
		literalOut.Close();
		if (compressOut != null) {
			compressOut.Close();
		}
		if (signOut != null) {
			signOut.Close();
		}
		if (paddingOut != null) {
			paddingOut.Close();
		}
		if (encryptOut != null) {
			encryptOut.Close();
		}
		encodeOut.Close();
		if (armorOut != null) {
			armorOut.Close();
		}
		baseOut.Close();
	}

	/// <summary>Factory class for wrapping output streams.</summary>
	public partial interface IOutputStreamFactory {
		/// <summary>Wrap the given base stream with another <c>OutputStream</c> and return the result.</summary>
		/// <param name="base">base output stream</param>
		/// <returns>wrapped output stream</returns>
		/// <exception cref="PgpException">if the wrapping stream cannot be instantiated</exception>
		OutputStream Get(OutputStream @base);
	}

	public sealed class IOutputStreamFactoryLambda(System.Func<OutputStream, OutputStream> body) : IOutputStreamFactory {
		public OutputStream Get(OutputStream a0) {
			return body(a0);
		}
	}

	internal static OpenPgpMessageOutputStream.Builder DoBuilder() {
		return new OpenPgpMessageOutputStream.Builder();
	}

	/// <summary>Builder class for <see cref="OpenPgpMessageOutputStream"/> instances.</summary>
	internal partial class Builder {
		internal OpenPgpMessageGenerator.IArmoredOutputStreamFactory armorFactory;

		internal OpenPgpMessageOutputStream.IOutputStreamFactory paddingStreamFactory;

		internal OpenPgpMessageOutputStream.IOutputStreamFactory encryptionStreamFactory;

		internal OpenPgpMessageOutputStream.IOutputStreamFactory signatureStreamFactory;

		internal OpenPgpMessageOutputStream.IOutputStreamFactory compressionStreamFactory;

		internal OpenPgpMessageOutputStream.IOutputStreamFactory literalDataStreamFactory;

		/// <summary>Specify a factory for ASCII armoring the message.</summary>
		/// <param name="factory">armor stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder Armor(OpenPgpMessageGenerator.IArmoredOutputStreamFactory factory) {
			this.armorFactory = factory;
			return this;
		}

		/// <summary>Specify a factory for encrypting the message.</summary>
		/// <param name="factory">encryption stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder Encrypt(OpenPgpMessageOutputStream.IOutputStreamFactory factory) {
			this.encryptionStreamFactory = factory;
			return this;
		}

		/// <summary>Specify a factory for padding the message.</summary>
		/// <param name="factory">padding stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder Padding(OpenPgpMessageOutputStream.IOutputStreamFactory factory) {
			this.paddingStreamFactory = factory;
			return this;
		}

		/// <summary>Specify a factory for signing the message.</summary>
		/// <param name="factory">signing stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder Sign(OpenPgpMessageOutputStream.IOutputStreamFactory factory) {
			this.signatureStreamFactory = factory;
			return this;
		}

		/// <summary>
		/// Specify a factory for compressing the message.
		/// '
		/// </summary>
		/// <param name="factory">compression stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder Compress(OpenPgpMessageOutputStream.IOutputStreamFactory factory) {
			this.compressionStreamFactory = factory;
			return this;
		}

		/// <summary>Specify a factory for literal-data-wrapping the message.</summary>
		/// <param name="factory">literal data stream factory</param>
		/// <returns>this</returns>
		public virtual OpenPgpMessageOutputStream.Builder LiteralData(OpenPgpMessageOutputStream.IOutputStreamFactory factory) {
			this.literalDataStreamFactory = factory;
			return this;
		}

		/// <summary>Construct the <see cref="OpenPgpMessageOutputStream"/> over the base output stream.</summary>
		/// <param name="baseOut">base output stream</param>
		/// <returns>OpenPGP message output stream</returns>
		/// <exception cref="PgpException">if a stream cannot be created</exception>
		/// <remarks>Throws <c>IOException</c> if a signature cannot be generated</remarks>
		public virtual OpenPgpMessageOutputStream Build(OutputStream baseOut) {
			return new OpenPgpMessageOutputStream(baseOut, this);
		}
	}

	/// <summary>
	/// OutputStream which updates <see cref="PgpSignatureGenerator"/> instances with data that is written to it.
	/// Note: Data written to this stream will *NOT* be forwarded to the underlying <c>OutputStream</c>.
	/// Once <see cref="OpenPgpMessageOutputStream.SignatureGeneratorOutputStream.Close"/> is called, it will generate <see cref="PgpSignature"/> objects from the generators and write
	/// those to the underlying <c>OutputStream</c>.
	/// </summary>
	internal partial class SignatureGeneratorOutputStream : OutputStream {
		internal readonly OutputStream @out;

		internal readonly List<PgpSignatureGenerator> signatureGenerators;

		public SignatureGeneratorOutputStream(OutputStream @out, List<PgpSignatureGenerator> signatureGenerators) {
			this.@out = @out;
			this.signatureGenerators = signatureGenerators;
		}

		public override void Write(int i) {
			foreach (PgpSignatureGenerator sigGen in signatureGenerators) {
				sigGen.Update((byte)i);
			}
		}

		public override void Write(byte[] b) {
			foreach (PgpSignatureGenerator sigGen in signatureGenerators) {
				sigGen.Update(b);
			}
		}

		public override void Write(byte[] b, int off, int len) {
			foreach (PgpSignatureGenerator sigGen in signatureGenerators) {
				sigGen.Update(b, off, len);
			}
		}

		public override void Close() {
			for (int i = signatureGenerators.Size() - 1; i >= 0; i--) {
				PgpSignatureGenerator gen = signatureGenerators.Get(i);
				PgpSignature sig = null;
				try {
					sig = gen.Generate();
				}
				catch (PgpException e) {
					throw new Org.BouncyCastle.Sharpen.RuntimeException(Throwables.TextOf(e), e);
				}
				sig.Encode(@out);
			}
		}
	}

	/// <summary>
	/// OutputStream which appends a <see cref="PaddingPacket"/> to the data
	/// once <see cref="OpenPgpMessageOutputStream.PaddingPacketAppenderOutputStream.Close"/> is called.
	/// </summary>
	internal partial class PaddingPacketAppenderOutputStream : OutputStream {
		internal readonly OutputStream @out;

		internal readonly OpenPgpMessageOutputStream.IPaddingPacketFactory packetFactory;

		public PaddingPacketAppenderOutputStream(OutputStream @out, OpenPgpMessageOutputStream.IPaddingPacketFactory packetFactory) {
			this.@out = @out;
			this.packetFactory = packetFactory;
		}

		public override void Write(byte[] b) {
			@out.Write(b);
		}

		public override void Write(byte[] b, int off, int len) {
			@out.Write(b, off, len);
		}

		public override void Write(int i) {
			@out.Write(i);
		}

		public override void Close() {
			packetFactory.ProvidePaddingPacket().Encode(@out);
			@out.Close();
		}
	}

	/// <summary>Factory interface for creating PGPPadding objects.</summary>
	public partial interface IPaddingPacketFactory {
		PgpPadding ProvidePaddingPacket();
	}

	public sealed class IPaddingPacketFactoryLambda(System.Func<PgpPadding> body) : IPaddingPacketFactory {
		public PgpPadding ProvidePaddingPacket() {
			return body();
		}
	}
}
