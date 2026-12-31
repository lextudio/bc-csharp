namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PgpCompressedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpCompressedData;
using PgpEncryptedDataList = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedDataList;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PgpLiteralData = Org.BouncyCastle.Bcpg.OpenPgp.PgpLiteralData;
using PgpMarker = Org.BouncyCastle.Bcpg.OpenPgp.PgpMarker;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;
using PgpOnePassSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignature;
using PgpOnePassSignatureList = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignatureList;
using PgpPadding = Org.BouncyCastle.Bcpg.OpenPgp.PgpPadding;
using PgpSessionKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSessionKey;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSignatureException = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureException;
using PgpSignatureList = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignatureList;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;

/// <summary>
/// An <c>InputStream</c> that processes an OpenPGP message.
/// Its contents are the plaintext from the messages LiteralData packet.
/// You can get information about the message (signatures, encryption method, message metadata)
/// by reading ALL data from the stream, closing it with <see cref="OpenPgpMessageInputStream.Close"/> and then retrieving a <see cref="OpenPgpMessageInputStream.Result"/> object
/// by calling <see cref="OpenPgpMessageInputStream.GetResult"/>.
/// </summary>
/// <remarks>
/// <para>
/// Unauthenticated plaintext note: data read from this stream has not yet been checked for integrity.
/// Decryption is performed as the stream is read, and the integrity of the message is only established once
/// <see cref="OpenPgpMessageInputStream.Close"/> has returned without throwing. For a version 1 Symmetrically Encrypted and Integrity Protected
/// Data packet, the Modification Detection Code covers the whole message and is verified at the end of the data,
/// so every plaintext byte is emitted before the check runs; a tampered message is reported by an
/// <c>IOException</c> from the final <see cref="OpenPgpMessageInputStream.Read"/> or from <see cref="OpenPgpMessageInputStream.Close"/>, after the plaintext has already
/// been handed over. A caller should therefore treat everything read from this stream as unverified, and should not
/// act on it, pass it on or parse it further until <see cref="OpenPgpMessageInputStream.Close"/> has completed normally. RFC 9580 sec. 13.7
/// discusses what releasing decrypted data before confirming its integrity can leak.
/// </para><para>
/// A version 2 packet is not affected in the same way: it is encrypted with an AEAD algorithm in chunks, and each
/// chunk's authentication tag is verified before that chunk's plaintext is emitted, so the unverified window is
/// bounded by one chunk. Signature verification is separate from either and is only complete once
/// <see cref="OpenPgpMessageInputStream.Close"/> has returned and <see cref="OpenPgpMessageInputStream.GetResult"/> has been consulted.</para>
/// </remarks>
public partial class OpenPgpMessageInputStream : InputStream {
	public static int MAX_RECURSION = 16;

	private readonly PgpObjectFactory objectFactory;

	private readonly OpenPgpImplementation implementation;

	private readonly OpenPgpMessageProcessor processor;

	private readonly OpenPgpMessageInputStream.Result.Builder resultBuilder;

	private readonly OpenPgpMessageInputStream.Layer layer;

	// the packet layer processed by this input stream
	private InputStream @in;

	// this layer's IntegrityProtectedInputStream, if it has one - closed by close(), see there
	private InputStream integrityProtectedIn;

	internal sealed class ArrayList_1 : ArrayList<OpenPgpMessageInputStream.PacketHandler> {
		internal ArrayList_1(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
			Init_();
		}

		private void Init_() {
			{
				Add(new OpenPgpMessageInputStream.SignatureListHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.OnePassSignatureHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.MarkerHandler());
				Add(new OpenPgpMessageInputStream.LiteralDataHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.CompressedDataHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.EncryptedDataHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.DefaultPacketHandler(this.outer_));
				// Must be last
			}
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	private List<OpenPgpMessageInputStream.PacketHandler> packetHandlers;

	internal sealed class ArrayList_2 : ArrayList<OpenPgpMessageInputStream.PacketHandler> {
		internal ArrayList_2(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
			Init_();
		}

		private void Init_() {
			{
				Add(new OpenPgpMessageInputStream.SignatureListHandler(this.outer_));
				Add(new OpenPgpMessageInputStream.PaddingHandler());
				Add(new OpenPgpMessageInputStream.MarkerHandler());
				Add(new OpenPgpMessageInputStream.DefaultPacketHandler(this.outer_));
			}
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	private List<OpenPgpMessageInputStream.PacketHandler> closeHandlers;

	internal OpenPgpMessageInputStream(PgpObjectFactory objectFactory, OpenPgpMessageProcessor processor) : this(objectFactory, processor, OpenPgpMessageInputStream.Result.DoBuilder()) {
	}

	private OpenPgpMessageInputStream(PgpObjectFactory objectFactory, OpenPgpMessageProcessor processor, OpenPgpMessageInputStream.Result.Builder resultBuilder) {
		Init_();
		this.objectFactory = objectFactory;
		this.processor = processor;
		this.implementation = processor.GetImplementation();
		this.resultBuilder = resultBuilder;
		try {
			this.layer = resultBuilder.OpenLayer();
		}
		catch (PgpException e) {
			// cannot happen
			throw new AssertionError(e);
		}
	}

	internal virtual void Process() {
		object next;
		while ((next = objectFactory.NextObject()) != null) {
			foreach (OpenPgpMessageInputStream.PacketHandler handler in packetHandlers) {
				if (handler.CanHandle(next)) {
					handler.Handle(next);
					break;
				}
			}
			if (@in != null) {
				return;
				// Found data stream, stop processing
			}
		}
	}

	public override void Close() {
		@in.Close();
		object next;
		while ((next = objectFactory.NextObject()) != null) {
			bool handled = false;
			for (Iterator<object> it = closeHandlers.Iterator(); it.HasNext(); ) {
				OpenPgpMessageInputStream.PacketHandler handler = (OpenPgpMessageInputStream.PacketHandler)it.Next();
				if (handler.CanHandle(next)) {
					handler.Close(next);
					handled = true;
					break;
				}
			}
			if (!handled) {
				processor.OnException(new PgpException("Unexpected trailing packet encountered: " + next.GetType().GetName()));
			}
		}
		// close it here: a truncated message never returns the -1 that makes it self-close and verify the MDC
		if (integrityProtectedIn != null) {
			integrityProtectedIn.Close();
		}
		resultBuilder.VerifySignatures(processor);
		resultBuilder.CloseLayer();
	}

	public override int Read() {
		int i = @in.Read();
		if (i >= 0) {
			layer.onePassSignatures.Update(i);
			layer.prefixedSignatures.Update(i);
			//            byte b = (byte)i;
			//            layer.onePassVerifier.update(b);
			//            layer.prefixedVerifier.update(b);
		}
		return i;
	}

	public override int ReadInto(byte[] b) {
		int i = @in.ReadInto(b);
		if (i >= 0) {
			layer.onePassSignatures.Update(b, 0, i);
			layer.prefixedSignatures.Update(b, 0, i);
			//            layer.onePassVerifier.update(b, 0, i);
			//            layer.prefixedVerifier.update(b, 0, i);
		}
		return i;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int bytesRead = @in.ReadInto(b, off, len);
		if (bytesRead > 0) {
			layer.onePassSignatures.Update(b, off, bytesRead);
			layer.prefixedSignatures.Update(b, off, bytesRead);
			//            layer.onePassVerifier.update(b, off, bytesRead);
			//            layer.prefixedVerifier.update(b, off, bytesRead);
		}
		return bytesRead;
	}

	public virtual OpenPgpMessageInputStream.Result GetResult() {
		return resultBuilder.Build();
	}

	public partial class Result {
		internal readonly List<OpenPgpSignature.OpenPgpDocumentSignature> documentSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();

		internal OpenPgpCertificate.OpenPgpComponentKey decryptionKey;

		internal char[] decryptionPassphrase;

		internal PgpSessionKey sessionKey;

		internal MessageEncryptionMechanism encryptionMethod = MessageEncryptionMechanism.Unencrypted();

		internal int compressionAlgorithm = 0;

		internal string filename;

		internal char fileFormat;

		internal Date fileModificationTime;

		internal Result(List<OpenPgpMessageInputStream.Layer> layers) {
			for (Iterator<OpenPgpMessageInputStream.Layer> it = layers.Iterator(); it.HasNext(); ) {
				OpenPgpMessageInputStream.Layer l = it.Next();
				if (l.signatures != null) {
					documentSignatures.AddAll(l.signatures);
				}
				if (l.nested is OpenPgpMessageInputStream.EncryptedData) {
					OpenPgpMessageInputStream.EncryptedData encryptedData = (OpenPgpMessageInputStream.EncryptedData)l.nested;
					encryptionMethod = encryptedData.encryption;
					sessionKey = encryptedData.sessionKey;
					decryptionKey = encryptedData.decryptionKey;
					decryptionPassphrase = encryptedData.decryptionPassphrase;
				}
				else if (l.nested is OpenPgpMessageInputStream.CompressedData) {
					OpenPgpMessageInputStream.CompressedData compressedData = (OpenPgpMessageInputStream.CompressedData)l.nested;
					compressionAlgorithm = compressedData.compressionAlgorithm;
				}
				else if (l.nested is OpenPgpMessageInputStream.LiteralData) {
					OpenPgpMessageInputStream.LiteralData literalData = (OpenPgpMessageInputStream.LiteralData)l.nested;
					filename = literalData.filename;
					fileFormat = literalData.encoding;
					fileModificationTime = literalData.modificationTime;
				}
			}
		}

		internal static OpenPgpMessageInputStream.Result.Builder DoBuilder() {
			return new OpenPgpMessageInputStream.Result.Builder();
		}

		public virtual MessageEncryptionMechanism EncryptionMethod {
			get {
				return encryptionMethod;
			}
		}

		public virtual OpenPgpCertificate.OpenPgpComponentKey DecryptionKey {
			get {
				return decryptionKey;
			}
		}

		public virtual char[] DecryptionPassphrase {
			get {
				return decryptionPassphrase;
			}
		}

		public virtual PgpSessionKey SessionKey {
			get {
				return sessionKey;
			}
		}

		public virtual int CompressionAlgorithm {
			get {
				return compressionAlgorithm;
			}
		}

		public virtual string Filename {
			get {
				return filename;
			}
		}

		public virtual char FileFormat {
			get {
				return fileFormat;
			}
		}

		public virtual Date FileModificationTime {
			get {
				return fileModificationTime;
			}
		}

		public virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Signatures {
			get {
				return new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>(documentSignatures);
			}
		}

		internal partial class Builder {
			internal readonly List<OpenPgpMessageInputStream.Layer> layers = new ArrayList<OpenPgpMessageInputStream.Layer>();

			internal Builder() {
			}

			internal virtual OpenPgpMessageInputStream.Layer Last() {
				return layers.Get(layers.Size() - 1);
			}

			/// <summary>Enter a nested OpenPGP packet layer.</summary>
			/// <returns>the new layer</returns>
			/// <exception cref="PgpException">
			/// if the parser exceeded the maximum nesting depth (<see cref="OpenPgpMessageInputStream.MAX_RECURSION"/>).
			/// </exception>
			internal virtual OpenPgpMessageInputStream.Layer OpenLayer() {
				if (layers.Size() >= MAX_RECURSION) {
					throw new PgpException("Exceeded maximum packet nesting depth.");
				}
				OpenPgpMessageInputStream.Layer layer = new OpenPgpMessageInputStream.Layer();
				layers.Add(layer);
				return layer;
			}

			/// <summary>Close a nested OpenPGP packet layer.</summary>
			internal virtual void CloseLayer() {
				for (int i = layers.Size() - 1; i >= 0; i--) {
					OpenPgpMessageInputStream.Layer l = layers.Get(i);
					if (l.IsOpen()) {
						l.Close();
						return;
					}
				}
			}

			/// <summary>
			/// Set the nested packet type of the current layer to <see cref="OpenPgpMessageInputStream.CompressedData"/>.
			/// </summary>
			/// <param name="compressionAlgorithm">compression algorithm ID</param>
			internal virtual void Compressed(int compressionAlgorithm) {
				Last().SetNested(new OpenPgpMessageInputStream.CompressedData(compressionAlgorithm));
			}

			/// <summary>Add One-Pass-Signature packets on the current layer.</summary>
			/// <param name="pgpOnePassSignatures">one pass signature packets</param>
			internal virtual void OnePassSignatures(PgpOnePassSignatureList pgpOnePassSignatures) {
				//                last().onePassVerifier.addSignatures(pgpOnePassSignatures.iterator());
				Last().onePassSignatures.AddOnePassSignatures(pgpOnePassSignatures);
			}

			/// <summary>Build the <see cref="OpenPgpMessageInputStream.Result"/>.</summary>
			/// <returns>result</returns>
			internal virtual OpenPgpMessageInputStream.Result Build() {
				return new OpenPgpMessageInputStream.Result(layers);
			}

			/// <summary>Add prefixed signatures on the current layer.</summary>
			/// <param name="prefixedSigs">prefixed signatures</param>
			internal virtual void PrefixedSignatures(PgpSignatureList prefixedSigs) {
				Last().prefixedSignatures.AddAll(prefixedSigs);
				//last().prefixedVerifier.addSignatures(prefixedSigs.iterator());
			}

			/// <summary>Initialize any signatures on the current layer, prefixed and one-pass-signatures.</summary>
			/// <param name="processor">message processor</param>
			internal virtual void InitSignatures(OpenPgpMessageProcessor processor) {
				Last().onePassSignatures.Init(processor);
				Last().prefixedSignatures.Init(processor);
				//                last().onePassVerifier.commonInit(processor);
				//                last().prefixedVerifier.commonInit(processor);
			}

			/// <summary>Verify all signatures on the current layer, prefixed and one-pass-signatures.</summary>
			/// <param name="processor">message processor</param>
			internal virtual void VerifySignatures(OpenPgpMessageProcessor processor) {
				OpenPgpMessageInputStream.Layer last = Last();
				if (last.signatures != null) {
					return;
				}
				last.signatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
				last.signatures.AddAll(last.onePassSignatures.Verify(processor));
				last.signatures.AddAll(last.prefixedSignatures.Verify(processor));
				//                last.signatures.addAll(last.onePassVerifier.verify(processor));
				//                last.signatures.addAll(last.prefixedVerifier.verify(processor));
			}

			/// <summary>Set literal data metadata on the current layer.</summary>
			/// <param name="fileName">filename</param>
			/// <param name="format">data format</param>
			/// <param name="modificationTime">modification time</param>
			internal virtual void LiteralData(string fileName, char format, Date modificationTime) {
				Last().SetNested(new OpenPgpMessageInputStream.LiteralData(fileName, format, modificationTime));
			}

			/// <summary>Set metadata from an encrypted data packet on the current layer.</summary>
			/// <param name="decrypted">decryption result</param>
			internal virtual void Encrypted(OpenPgpMessageProcessor.Decrypted decrypted) {
				Last().SetNested(new OpenPgpMessageInputStream.EncryptedData(decrypted));
			}
		}
	}

	internal partial class Layer {
		internal readonly OpenPgpMessageInputStream.OnePassSignatures onePassSignatures = new OpenPgpMessageInputStream.OnePassSignatures();

		internal readonly OpenPgpMessageInputStream.PrefixedSignatures prefixedSignatures = new OpenPgpMessageInputStream.PrefixedSignatures();

		//        private final OnePassSignatureVerifier onePassVerifier = new OnePassSignatureVerifier();
		//        private final PrefixedSignatureVerifier prefixedVerifier = new PrefixedSignatureVerifier();
		internal List<OpenPgpSignature.OpenPgpDocumentSignature> signatures = null;

		internal OpenPgpMessageInputStream.Nested nested;

		internal bool open = true;

		internal virtual void SetNested(OpenPgpMessageInputStream.Nested nested) {
			this.nested = nested;
		}

		internal virtual void Close() {
			this.open = false;
		}

		internal virtual bool IsOpen() {
			return open;
		}
	}

	internal partial class Nested {
	}

	internal partial class CompressedData : OpenPgpMessageInputStream.Nested {
		internal readonly int compressionAlgorithm;

		public CompressedData(int algorithm) {
			this.compressionAlgorithm = algorithm;
		}
	}

	internal partial class LiteralData : OpenPgpMessageInputStream.Nested {
		internal readonly string filename;

		internal readonly char encoding;

		internal readonly Date modificationTime;

		internal LiteralData(string filename, char encoding, Date modificationTime) {
			this.filename = filename;
			this.encoding = encoding;
			this.modificationTime = modificationTime;
		}
	}

	internal partial class EncryptedData : OpenPgpMessageInputStream.Nested {
		internal readonly OpenPgpCertificate.OpenPgpComponentKey decryptionKey;

		internal readonly char[] decryptionPassphrase;

		internal readonly PgpSessionKey sessionKey;

		internal readonly MessageEncryptionMechanism encryption;

		internal EncryptedData(OpenPgpMessageProcessor.Decrypted decrypted) {
			this.decryptionKey = decrypted.decryptionKey;
			this.decryptionPassphrase = decrypted.decryptionPassphrase;
			this.sessionKey = decrypted.sessionKey;
			if (decrypted.esk.EncData is SymmetricEncIntegrityPacket) {
				SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)decrypted.esk.EncData;
				if (seipd.Version == SymmetricEncIntegrityPacket.Version2) {
					encryption = MessageEncryptionMechanism.Aead(seipd.CipherAlgorithm, seipd.AeadAlgorithm);
				}
				else {
					encryption = MessageEncryptionMechanism.IntegrityProtected(sessionKey.Algorithm);
				}
			}
			else if (decrypted.esk.EncData is AeadEncDataPacket) {
				encryption = MessageEncryptionMechanism.LibrePgp(sessionKey.Algorithm);
			}
			else {
				throw new Org.BouncyCastle.Sharpen.RuntimeException("Unexpected encrypted data packet type: " + decrypted.esk.GetType().GetName());
			}
		}
	}

	internal partial class PacketHandler {
		public virtual bool CanHandle(object packet) {
			return false;
		}

		public virtual void Handle(object packet) {
		}

		public virtual void Close(object packet) {
		}
	}

	internal partial class SignatureListHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpSignatureList;
		}

		public override void Handle(object packet) {
			PgpSignatureList prefixedSigs = (PgpSignatureList)packet;
			outer_.resultBuilder.PrefixedSignatures(prefixedSigs);
		}

		public override void Close(object packet) {
			PgpSignatureList sigList = (PgpSignatureList)packet;
			outer_.resultBuilder.Last().onePassSignatures.AddSignatures(sigList);
			//resultBuilder.last().onePassVerifier.addPGPSinatures(sigList.iterator());
		}

		public SignatureListHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class LiteralDataHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpLiteralData;
		}

		public override void Handle(object packet) {
			PgpLiteralData literalData = (PgpLiteralData)packet;
			outer_.resultBuilder.LiteralData(literalData.FileName, (char)literalData.Format, Org.BouncyCastle.Sharpen.NetTypes.ToDate(literalData.ModificationTime));
			outer_.@in = Org.BouncyCastle.Sharpen.InputStream.From(literalData.GetDataStream());
			outer_.resultBuilder.InitSignatures(outer_.processor);
		}

		public LiteralDataHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class OnePassSignatureHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpOnePassSignatureList;
		}

		public override void Handle(object packet) {
			PgpOnePassSignatureList pgpOnePassSignatures = (PgpOnePassSignatureList)packet;
			outer_.resultBuilder.OnePassSignatures(pgpOnePassSignatures);
		}

		public OnePassSignatureHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class MarkerHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpMarker;
		}
	}

	internal partial class CompressedDataHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpCompressedData;
		}

		public override void Handle(object packet) {
			PgpCompressedData compressedData = (PgpCompressedData)packet;
			outer_.resultBuilder.Compressed(((int)compressedData.Algorithm));
			// A compressed data packet declares no decompressed length, so the expansion is
			// bounded here rather than left to the consumer: by the time bytes reach a caller
			// counting them off the stream, the decompression producing them has already
			// happened. MAX_RECURSION caps how many compression layers nest, not how much any
			// one of them yields.
			InputStream decompressed = Org.BouncyCastle.Sharpen.InputStream.From(compressedData.GetDataStream(outer_.processor.GetPolicy().MaximumDecompressedDataSize));
			ProcessNestedStream(decompressed);
		}

		internal void ProcessNestedStream(InputStream input) {
			InputStream decodeIn = BcpgInputStream.Wrap(input);
			PgpObjectFactory decFac = outer_.implementation.PgpObjectFactory(decodeIn);
			OpenPgpMessageInputStream nestedIn = new OpenPgpMessageInputStream(decFac, outer_.processor, outer_.resultBuilder);
			outer_.@in = nestedIn;
			nestedIn.Process();
		}

		public CompressedDataHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class EncryptedDataHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpEncryptedDataList;
		}

		public override void Handle(object packet) {
			PgpEncryptedDataList encryptedDataList = (PgpEncryptedDataList)packet;
			OpenPgpMessageProcessor.Decrypted decrypted = outer_.processor.Decrypt(encryptedDataList);
			outer_.resultBuilder.Encrypted(decrypted);
			outer_.integrityProtectedIn = decrypted.inputStream;
			ProcessNestedStream(decrypted.inputStream);
		}

		internal void ProcessNestedStream(InputStream input) {
			InputStream decodeIn = BcpgInputStream.Wrap(input);
			PgpObjectFactory decFac = outer_.implementation.PgpObjectFactory(decodeIn);
			OpenPgpMessageInputStream nestedIn = new OpenPgpMessageInputStream(decFac, outer_.processor, outer_.resultBuilder);
			outer_.@in = nestedIn;
			nestedIn.Process();
		}

		public EncryptedDataHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class PaddingHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return packet is PgpPadding;
		}
	}

	internal partial class DefaultPacketHandler : OpenPgpMessageInputStream.PacketHandler {
		public override bool CanHandle(object packet) {
			return true;
			// Catch-all handler
		}

		public override void Handle(object packet) {
			outer_.processor.OnException(new PgpException("Unexpected packet: " + packet.GetType().GetName()));
		}

		public DefaultPacketHandler(OpenPgpMessageInputStream outer_) {
			this.outer_ = outer_;
		}

		internal readonly OpenPgpMessageInputStream outer_;
	}

	internal partial class OnePassSignatures {
		internal readonly List<PgpOnePassSignature> onePassSignatures = new ArrayList<PgpOnePassSignature>();

		internal readonly List<PgpSignature> signatures = new ArrayList<PgpSignature>();

		internal readonly Map<PgpOnePassSignature, OpenPgpCertificate.OpenPgpComponentKey> issuers = new HashMap<PgpOnePassSignature, OpenPgpCertificate.OpenPgpComponentKey>();

		internal OnePassSignatures() {
		}

		internal virtual void AddOnePassSignatures(PgpOnePassSignatureList onePassSignatures) {
			for (Iterator<object> it = onePassSignatures.Iterator(); it.HasNext(); ) {
				PgpOnePassSignature ops = (PgpOnePassSignature)it.Next();
				this.onePassSignatures.Add(ops);
			}
		}

		internal virtual void AddSignatures(PgpSignatureList signatures) {
			for (Iterator<object> it = signatures.Iterator(); it.HasNext(); ) {
				PgpSignature signature = (PgpSignature)it.Next();
				this.signatures.Add(signature);
			}
		}

		internal virtual void Init(OpenPgpMessageProcessor processor) {
			for (Iterator<object> it = onePassSignatures.Iterator(); it.HasNext(); ) {
				PgpOnePassSignature ops = (PgpOnePassSignature)it.Next();
				KeyIdentifier identifier = ops.KeyIdentifier;
				OpenPgpCertificate cert = processor.ProvideCertificate(identifier);
				if (cert == null) {
					continue;
				}
				try {
					OpenPgpCertificate.OpenPgpComponentKey key = cert.GetKey(identifier);
					if (key == null) {
						// a provided certificate that does not actually carry the issuer key
						continue;
					}
					issuers.Put(ops, key);
					ops.Init(processor.GetImplementation().PgpContentVerifierBuilderProvider(), key.PGPPublicKey);
				}
				catch (PgpException e) {
					processor.OnException(e);
				}
			}
		}

		internal virtual void Update(int i) {
			for (Iterator<object> it = onePassSignatures.Iterator(); it.HasNext(); ) {
				PgpOnePassSignature onePassSignature = (PgpOnePassSignature)it.Next();
				if (issuers.ContainsKey(onePassSignature)) {
					onePassSignature.Update((byte)i);
				}
			}
		}

		internal virtual void Update(byte[] b, int off, int len) {
			for (Iterator<object> it = onePassSignatures.Iterator(); it.HasNext(); ) {
				PgpOnePassSignature onePassSignature = (PgpOnePassSignature)it.Next();
				if (issuers.ContainsKey(onePassSignature)) {
					onePassSignature.Update(b, off, len);
				}
			}
		}

		internal virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Verify(OpenPgpMessageProcessor processor) {
			// the policy the processor was configured with, not the implementation default it may override
			IOpenPgpPolicy policy = processor.GetPolicy();
			List<OpenPgpSignature.OpenPgpDocumentSignature> dataSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
			int num = onePassSignatures.Size();
			for (int i = 0; i < signatures.Size(); i++) {
				PgpSignature signature = signatures.Get(i);
				PgpOnePassSignature ops = onePassSignatures.Get(num - i - 1);
				OpenPgpCertificate.OpenPgpComponentKey key = issuers.Get(ops);
				if (key == null) {
					continue;
				}
				OpenPgpSignature.OpenPgpDocumentSignature dataSignature = new OpenPgpSignature.OpenPgpDocumentSignature(signature, key);
				try {
					dataSignature.Sanitize(key, policy);
				}
				catch (PgpSignatureException e) {
					// signature rejected by policy (e.g. weak hash) - skip it, do NOT fall through to
					// verify()/report it as correct. Matches the detached- and prefixed-signature paths.
					processor.OnException(e);
					continue;
				}
				if (!dataSignature.CreatedInBounds(processor.GetVerifyNotBefore(), processor.GetVerifyNotAfter())) {
					// sig is not in bounds
					continue;
				}
				try {
					dataSignature.Verify(ops);
				}
				catch (PgpException e) {
					processor.OnException(e);
				}
				dataSignatures.Add(dataSignature);
			}
			return dataSignatures;
		}
	}

	internal partial class PrefixedSignatures {
		internal readonly List<PgpSignature> prefixedSignatures = new ArrayList<PgpSignature>();

		internal readonly List<OpenPgpSignature.OpenPgpDocumentSignature> dataSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();

		internal PrefixedSignatures() {
		}

		internal virtual void AddAll(PgpSignatureList signatures) {
			for (Iterator<object> it = signatures.Iterator(); it.HasNext(); ) {
				PgpSignature signature = (PgpSignature)it.Next();
				this.prefixedSignatures.Add(signature);
			}
		}

		internal virtual void Init(OpenPgpMessageProcessor processor) {
			for (Iterator<object> it = prefixedSignatures.Iterator(); it.HasNext(); ) {
				PgpSignature sig = (PgpSignature)it.Next();
				KeyIdentifier identifier = OpenPgpSignature.GetMostExpressiveIdentifier(sig.KeyIdentifiers);
				if (identifier == null) {
					continue;
				}
				OpenPgpCertificate cert = processor.ProvideCertificate(identifier);
				if (cert == null) {
					continue;
				}
				OpenPgpCertificate.OpenPgpComponentKey key = cert.GetKey(identifier);
				if (key == null) {
					continue;
				}
				OpenPgpSignature.OpenPgpDocumentSignature signature = new OpenPgpSignature.OpenPgpDocumentSignature(sig, key);
				try {
					signature.signature.Init(processor.GetImplementation().PgpContentVerifierBuilderProvider(), key.PGPPublicKey);
				}
				catch (PgpException e) {
					processor.OnException(e);
					continue;
				}
				// an uninitialised PGPSignature throws out of update(), i.e. out of read()
				dataSignatures.Add(signature);
			}
		}

		internal virtual void Update(int i) {
			for (Iterator<object> it = dataSignatures.Iterator(); it.HasNext(); ) {
				OpenPgpSignature.OpenPgpDocumentSignature signature = (OpenPgpSignature.OpenPgpDocumentSignature)it.Next();
				signature.signature.Update((byte)i);
			}
		}

		internal virtual void Update(byte[] buf, int off, int len) {
			for (Iterator<object> it = dataSignatures.Iterator(); it.HasNext(); ) {
				OpenPgpSignature.OpenPgpDocumentSignature signature = (OpenPgpSignature.OpenPgpDocumentSignature)it.Next();
				signature.signature.Update(buf, off, len);
			}
		}

		internal virtual List<OpenPgpSignature.OpenPgpDocumentSignature> Verify(OpenPgpMessageProcessor processor) {
			List<OpenPgpSignature.OpenPgpDocumentSignature> verifiedSignatures = new ArrayList<OpenPgpSignature.OpenPgpDocumentSignature>();
			// the policy the processor was configured with, not the implementation default it may override
			IOpenPgpPolicy policy = processor.GetPolicy();
			for (Iterator<object> it = dataSignatures.Iterator(); it.HasNext(); ) {
				OpenPgpSignature.OpenPgpDocumentSignature sig = (OpenPgpSignature.OpenPgpDocumentSignature)it.Next();
				try {
					sig.Sanitize(sig.issuer, policy);
				}
				catch (PgpSignatureException e) {
					processor.OnException(e);
					continue;
				}
				try {
					sig.Verify();
				}
				catch (PgpException e) {
					processor.OnException(e);
				}
				verifiedSignatures.Add(sig);
			}
			return verifiedSignatures;
		}
	}

	private void Init_() {
		packetHandlers = new ArrayList_1(this);
		closeHandlers = new ArrayList_2(this);
	}
}
