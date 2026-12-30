namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using UnknownPacket = Org.BouncyCastle.Bcpg.UnknownPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/*
 * General class for reading a PGP object stream.
 * <p>
 * Note: if this class finds a {@link PGPPublicKey} or a {@link PGPSecretKey} it will create a
 * {@link PGPPublicKeyRing}, or a {@link PGPSecretKeyRing} for each key found. If all you are trying
 * to do is read a key ring file use either {@link PGPPublicKeyRingCollection} or
 * {@link PGPSecretKeyRingCollection}.
 * </p><p>
 * This factory supports reading the following types of objects: </p>
 * <ul>
 * <li>{@link PacketTags#SIGNATURE} - produces a {@link PGPSignatureList}</li>
 * <li>{@link PacketTags#SECRET_KEY} - produces a {@link PGPSecretKeyRing}</li>
 * <li>{@link PacketTags#PUBLIC_KEY} - produces a {@link PGPPublicKeyRing}</li>
 * <li>{@link PacketTags#PUBLIC_SUBKEY} - produces a {@link PGPPublicKey}</li>
 * <li>{@link PacketTags#COMPRESSED_DATA} - produces a {@link PGPCompressedData}</li>
 * <li>{@link PacketTags#LITERAL_DATA} - produces a {@link PGPLiteralData}</li>
 * <li>{@link PacketTags#PUBLIC_KEY_ENC_SESSION} - produces a {@link PGPEncryptedDataList}</li>
 * <li>{@link PacketTags#SYMMETRIC_KEY_ENC_SESSION} - produces a {@link PGPEncryptedDataList}</li>
 * <li>{@link PacketTags#ONE_PASS_SIGNATURE} - produces a {@link PGPOnePassSignatureList}</li>
 * <li>{@link PacketTags#MARKER} - produces a {@link PGPMarker}</li>
 * </ul>
 */
public partial class PgpObjectFactory : global::Org.BouncyCastle.Utilities.IIterable<object> {
	private BcpgInputStream @in;

	private IKeyFingerPrintCalculator fingerPrintCalculator;

	private bool throwForUnknownCriticalPackets = false;

	/*
	 * Create an object factory suitable for reading PGP objects such as keys, key rings and key
	 * ring collections, or PGP encrypted data.
	 *
	 * @param in                    stream to read PGP data from.
	 * @param fingerPrintCalculator calculator to use in key finger print calculations.
	 */
	public PgpObjectFactory(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.@in = BcpgInputStream.Wrap(@in);
		this.fingerPrintCalculator = fingerPrintCalculator;
	}

	/*
	 * Create an object factory suitable for reading PGP objects such as keys, key rings and key
	 * ring collections, or PGP encrypted data.
	 *
	 * @param bytes                 PGP encoded data.
	 * @param fingerPrintCalculator calculator to use in key finger print calculations.
	 */
	public PgpObjectFactory(byte[] bytes, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(bytes), fingerPrintCalculator) {
	}

	/*
	 * Return the next object in the stream, or <code>null</code> if the end of stream is reached.
	 *
	 * @return one of the supported objects - see class docs for details.
	 * @throws IOException if an error occurs reading from the wrapped stream or parsing data, including
	 * a packet of a version this implementation does not support (the {@link UnsupportedPacketVersionException}
	 * is available as the cause) and a packet or packet sequence the object built from it refuses as
	 * malformed, such as a version 4 SKESK before a version 2 SEIPD (the IllegalArgumentException or
	 * IllegalStateException is available as the cause).
	 */
	public virtual object NextObject() {
		try {
			return ReadNextObject();
		}
		catch (UnsupportedPacketVersionException e) {
			throw Exceptions.IoException(e.Message, e);
		}
		catch (System.ArgumentException e) {
			// the objects built from the packets report a structure they refuse unchecked
			throw Exceptions.IoException(e.Message, e);
		}
		catch (System.InvalidOperationException e) {
			throw Exceptions.IoException(e.Message, e);
		}
	}

	private object ReadNextObject() {
		int tag = ((int)@in.NextPacketTag());
		switch (tag) {
		case -1:
			return null;
		case IPacketTags.RESERVED:
		case IPacketTags.EXPERIMENTAL_1:
		case IPacketTags.EXPERIMENTAL_2:
		case IPacketTags.EXPERIMENTAL_3:
		case IPacketTags.EXPERIMENTAL_4:
			return @in.ReadPacket();
		case IPacketTags.SIGNATURE:
			{
				ArrayList<object> l = new ArrayList<object>();
				while (((int)@in.NextPacketTag()) == IPacketTags.SIGNATURE) {
					try {
						l.Add(new PgpSignature(@in));
					}
					catch (UnsupportedPacketVersionException e) {
						// Signatures of unsupported version MUST BE ignored
						// see: https://tests.sequoia-pgp.org/#Detached_signatures_with_unknown_packets
						continue;
					}
					catch (PgpException e) {
						throw Exceptions.IoException("can't create signature object: " + Strings.Of(e), e);
					}
				}
				return new PgpSignatureList((PgpSignature[])l.ToArray(new PgpSignature[l.Size()]));
			}
		case IPacketTags.SECRET_KEY:
			try {
				return new PgpSecretKeyRing(@in, fingerPrintCalculator);
			}
			catch (PgpException e) {
				throw Exceptions.IoException("can't create secret key object: " + Strings.Of(e), e);
			}
		case IPacketTags.PUBLIC_KEY:
			return new PgpPublicKeyRing(@in, fingerPrintCalculator);
		case IPacketTags.PUBLIC_SUBKEY:
			try {
				return PgpPublicKeyRing.ReadSubkey(@in, fingerPrintCalculator);
			}
			catch (PgpException e) {
				throw Exceptions.IoException("processing error: " + e.Message, e);
			}
		case IPacketTags.COMPRESSED_DATA:
			return new PgpCompressedData(@in);
		case IPacketTags.LITERAL_DATA:
			return new PgpLiteralData(@in);
		case IPacketTags.TRUST:
			return new PgpTrust(@in);
		case IPacketTags.PUBLIC_KEY_ENC_SESSION:
		case IPacketTags.SYMMETRIC_KEY_ENC_SESSION:
		case IPacketTags.SYMMETRIC_KEY_ENC:
		case IPacketTags.SYM_ENC_INTEGRITY_PRO:
		case IPacketTags.AEAD_ENC_DATA:
			return new PgpEncryptedDataList(@in);
		case IPacketTags.ONE_PASS_SIGNATURE:
			{
				ArrayList<object> l = new ArrayList<object>();
				while (((int)@in.NextPacketTag()) == IPacketTags.ONE_PASS_SIGNATURE) {
					try {
						l.Add(new PgpOnePassSignature(@in));
					}
					catch (PgpException e) {
						throw Exceptions.IoException("can't create one pass signature object: " + Strings.Of(e), e);
					}
				}
				return new PgpOnePassSignatureList((PgpOnePassSignature[])l.ToArray(new PgpOnePassSignature[l.Size()]));
			}
		case IPacketTags.MARKER:
			return new PgpMarker(@in);
		case IPacketTags.PADDING:
			return new PgpPadding(@in);
		case IPacketTags.MOD_DETECTION_CODE:
		case IPacketTags.USER_ID:
		case IPacketTags.USER_ATTRIBUTE:
			return new UnknownPacket((global::Org.BouncyCastle.Bcpg.PacketTag)(tag), @in);
		}
		int nextTag = ((int)@in.NextPacketTag());
		Packet packet = @in.ReadPacket();
		if (!(packet is UnknownPacket)) {
			// A tag not handled by the switch above but decoded into a typed Packet by
			// BCPGInputStream.readPacket() (e.g. SECRET_SUBKEY) would otherwise throw an
			// unchecked ClassCastException here, escaping this method's throws IOException contract.
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		UnknownPacket unknownPacket = (UnknownPacket)packet;
		if (throwForUnknownCriticalPackets && unknownPacket.IsCritical) {
			// Leave the error message intact for backwards compatibility
			throw new System.IO.IOException("unknown object in stream: " + nextTag);
		}
		return unknownPacket;
	}

	internal sealed class Iterator_1 : global::Org.BouncyCastle.Sharpen.Iterator<object> {
		internal Iterator_1(PgpObjectFactory outer_) {
			this.outer_ = outer_;
		}

		internal bool triedNext = false;

		internal object obj = null;

		public bool HasNext() {
			if (!triedNext) {
				triedNext = true;
				obj = GetObject();
			}
			return obj != null;
		}

		public object Next() {
			if (!HasNext()) {
				throw new NoSuchElementException();
			}
			triedNext = false;
			return obj;
		}

		public void Remove() {
			throw new System.NotSupportedException("Cannot remove element from factory.");
		}

		internal object GetObject() {
			try {
				return this.outer_.NextObject();
			}
			catch (System.IO.IOException e) {
				throw new PgpRuntimeOperationException("Iterator failed to get next object: " + e.Message, e);
			}
		}

		internal readonly PgpObjectFactory outer_;
	}

	/*
	 * Support method for Iterable where available.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<object> Iterator() {
		return new Iterator_1(this);
	}

	/*
	 * If set to true, the object factory will throw an {@link IOException} if it encounters an unknown packet with a
	 * packet tag within the critical range (0 - 39).
	 *
	 * @param throwException whether to throw
	 * @return object factory
	 */
	public virtual PgpObjectFactory SetThrowForUnknownCriticalPackets(bool throwException) {
		this.throwForUnknownCriticalPackets = throwException;
		return this;
	}
}
