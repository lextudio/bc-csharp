namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using UnknownPacket = Org.BouncyCastle.Bcpg.UnknownPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/// <summary>General class for reading a PGP object stream.</summary>
/// <remarks>
/// <para>
/// Note: if this class finds a <see cref="PgpPublicKey"/> or a <see cref="PgpSecretKey"/> it will create a
/// <see cref="PgpPublicKeyRing"/>, or a <see cref="PgpSecretKeyRing"/> for each key found. If all you are trying
/// to do is read a key ring file use either <see cref="PgpPublicKeyRingCollection"/> or
/// <see cref="PgpSecretKeyRingCollection"/>.
/// </para><para>
/// This factory supports reading the following types of objects: </para>
/// <list type="bullet">
/// <item><description><see cref="IPacketTags.SIGNATURE"/> - produces a <see cref="PgpSignatureList"/></description></item>
/// <item><description><see cref="IPacketTags.SecretKey"/> - produces a <see cref="PgpSecretKeyRing"/></description></item>
/// <item><description><see cref="IPacketTags.PUBLIC_KEY"/> - produces a <see cref="PgpPublicKeyRing"/></description></item>
/// <item><description><see cref="IPacketTags.PublicSubkey"/> - produces a <see cref="PgpPublicKey"/></description></item>
/// <item><description><see cref="IPacketTags.CompressedData"/> - produces a <see cref="PgpCompressedData"/></description></item>
/// <item><description><see cref="IPacketTags.LiteralData"/> - produces a <see cref="PgpLiteralData"/></description></item>
/// <item><description><see cref="IPacketTags.PublicKeyEncSession"/> - produces a <see cref="PgpEncryptedDataList"/></description></item>
/// <item><description><see cref="IPacketTags.SymmetricKeyEncSession"/> - produces a <see cref="PgpEncryptedDataList"/></description></item>
/// <item><description><see cref="IPacketTags.OnePassSignature"/> - produces a <see cref="PgpOnePassSignatureList"/></description></item>
/// <item><description><see cref="IPacketTags.Marker"/> - produces a <see cref="PgpMarker"/></description></item>
/// </list>
/// </remarks>
public partial class PgpObjectFactory : global::Org.BouncyCastle.Utilities.IIterable<object> {
	private BcpgInputStream @in;

	private IKeyFingerPrintCalculator fingerPrintCalculator;

	private bool throwForUnknownCriticalPackets = false;

	/// <summary>
	/// Create an object factory suitable for reading PGP objects such as keys, key rings and key
	/// ring collections, or PGP encrypted data.
	/// </summary>
	/// <param name="in">stream to read PGP data from.</param>
	/// <param name="fingerPrintCalculator">calculator to use in key finger print calculations.</param>
	public PgpObjectFactory(InputStream @in, IKeyFingerPrintCalculator fingerPrintCalculator) {
		this.@in = BcpgInputStream.Wrap(@in);
		this.fingerPrintCalculator = fingerPrintCalculator;
	}

	/// <summary>
	/// Create an object factory suitable for reading PGP objects such as keys, key rings and key
	/// ring collections, or PGP encrypted data.
	/// </summary>
	/// <param name="bytes">PGP encoded data.</param>
	/// <param name="fingerPrintCalculator">calculator to use in key finger print calculations.</param>
	public PgpObjectFactory(byte[] bytes, IKeyFingerPrintCalculator fingerPrintCalculator) : this(new ByteArrayInputStream(bytes), fingerPrintCalculator) {
	}

	/// <summary>Return the next object in the stream, or <c>null</c> if the end of stream is reached.</summary>
	/// <returns>one of the supported objects - see class docs for details.</returns>
	/// <remarks>
	/// Throws <c>IOException</c> if an error occurs reading from the wrapped stream or parsing data, including
	/// a packet of a version this implementation does not support (the <see cref="UnsupportedPacketVersionException"/>
	/// is available as the cause) and a packet or packet sequence the object built from it refuses as
	/// malformed, such as a version 4 SKESK before a version 2 SEIPD (the IllegalArgumentException or
	/// IllegalStateException is available as the cause).
	/// </remarks>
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
		case IPacketTags.Reserved:
		case IPacketTags.Experimental1:
		case IPacketTags.Experimental2:
		case IPacketTags.Experimental3:
		case IPacketTags.Experimental4:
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
		case IPacketTags.SecretKey:
			try {
				return new PgpSecretKeyRing(@in, fingerPrintCalculator);
			}
			catch (PgpException e) {
				throw Exceptions.IoException("can't create secret key object: " + Strings.Of(e), e);
			}
		case IPacketTags.PUBLIC_KEY:
			return new PgpPublicKeyRing(@in, fingerPrintCalculator);
		case IPacketTags.PublicSubkey:
			try {
				return PgpPublicKeyRing.ReadSubkey(@in, fingerPrintCalculator);
			}
			catch (PgpException e) {
				throw Exceptions.IoException("processing error: " + e.Message, e);
			}
		case IPacketTags.CompressedData:
			return new PgpCompressedData(@in);
		case IPacketTags.LiteralData:
			return new PgpLiteralData(@in);
		case IPacketTags.Trust:
			return new PgpTrust(@in);
		case IPacketTags.PublicKeyEncSession:
		case IPacketTags.SymmetricKeyEncSession:
		case IPacketTags.SymmetricKeyEnc:
		case IPacketTags.SymEncIntegrityPro:
		case IPacketTags.AeadEncData:
			return new PgpEncryptedDataList(@in);
		case IPacketTags.OnePassSignature:
			{
				ArrayList<object> l = new ArrayList<object>();
				while (((int)@in.NextPacketTag()) == IPacketTags.OnePassSignature) {
					try {
						l.Add(new PgpOnePassSignature(@in));
					}
					catch (PgpException e) {
						throw Exceptions.IoException("can't create one pass signature object: " + Strings.Of(e), e);
					}
				}
				return new PgpOnePassSignatureList((PgpOnePassSignature[])l.ToArray(new PgpOnePassSignature[l.Size()]));
			}
		case IPacketTags.Marker:
			return new PgpMarker(@in);
		case IPacketTags.PADDING:
			return new PgpPadding(@in);
		case IPacketTags.ModDetectionCode:
		case IPacketTags.UserId:
		case IPacketTags.UserAttribute:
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

	/// <summary>Support method for Iterable where available.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<object> Iterator() {
		return new Iterator_1(this);
	}

	/// <summary>
	/// If set to true, the object factory will throw an <c>IOException</c> if it encounters an unknown packet with a
	/// packet tag within the critical range (0 - 39).
	/// </summary>
	/// <param name="throwException">whether to throw</param>
	/// <returns>object factory</returns>
	public virtual PgpObjectFactory SetThrowForUnknownCriticalPackets(bool throwException) {
		this.throwForUnknownCriticalPackets = throwException;
		return this;
	}
}
