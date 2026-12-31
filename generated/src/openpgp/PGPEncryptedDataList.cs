namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using BcpgInputStream = Org.BouncyCastle.Bcpg.BcpgInputStream;
using IPacketTags = Org.BouncyCastle.Bcpg.IPacketTags;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using Packet = Org.BouncyCastle.Bcpg.Packet;
using PublicKeyEncSessionPacket = Org.BouncyCastle.Bcpg.PublicKeyEncSessionPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using SymmetricKeyEncSessionPacket = Org.BouncyCastle.Bcpg.SymmetricKeyEncSessionPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/// <summary>
/// A holder for a list of PGP encryption method packets and the encrypted data associated with them.
/// </summary>
/// <remarks>
/// <para>
/// This holder supports reading a sequence of the following encryption methods, followed by an
/// encrypted data packet:</para>
/// <list type="bullet">
/// <item><description><see cref="IPacketTags.SymmetricKeyEncSession"/> - produces a <see cref="PgpPbeEncryptedData"/></description></item>
/// <item><description><see cref="IPacketTags.PublicKeyEncSession"/> - produces a <see cref="PgpPublicKeyEncryptedData"/></description></item>
/// </list>
/// <para>
/// All of the objects returned from this holder share a reference to the same encrypted data input
/// stream, which can only be consumed once.
/// </para>
/// </remarks>
public partial class PgpEncryptedDataList : global::Org.BouncyCastle.Utilities.IIterable<PgpEncryptedData> {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PgpEncryptedDataList)).GetName());

	internal List<PgpEncryptedData> methods = new ArrayList<PgpEncryptedData>();

	internal InputStreamPacket data;

	/// <summary>
	/// Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	/// encrypted data packet from a stream.
	/// </summary>
	/// <param name="encData">a byte array containing an encrypted stream.</param>
	/// <remarks>
	/// <para>
	/// The first packet in the stream should be one of <see cref="IPacketTags.SymmetricKeyEncSession"/>
	/// or <see cref="IPacketTags.PublicKeyEncSession"/>.
	/// </para><para>Throws <c>IOException</c> if an error occurs reading from the PGP input.</para>
	/// </remarks>
	public PgpEncryptedDataList(byte[] encData) : this(Utilities.CreateBcpgInputStream(new ByteArrayInputStream(encData), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.PublicKeyEncSession), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.SymmetricKeyEncSession))) {
	}

	/// <summary>
	/// Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	/// encrypted data packet from a stream.
	/// </summary>
	/// <param name="inStream">the input stream being read.</param>
	/// <remarks>
	/// <para>
	/// The first packet in the stream should be one of <see cref="IPacketTags.SymmetricKeyEncSession"/>
	/// or <see cref="IPacketTags.PublicKeyEncSession"/>.
	/// </para><para>Throws <c>IOException</c> if an error occurs reading from the PGP input.</para>
	/// </remarks>
	public PgpEncryptedDataList(InputStream inStream) : this(Utilities.CreateBcpgInputStream(inStream, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.PublicKeyEncSession), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.SymmetricKeyEncSession))) {
	}

	/// <summary>
	/// Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	/// encrypted data packet from the stream.
	/// </summary>
	/// <param name="pIn">the PGP object stream being read.</param>
	/// <remarks>
	/// <para>
	/// The next packet in the stream should be one of <see cref="IPacketTags.SymmetricKeyEncSession"/>
	/// or <see cref="IPacketTags.PublicKeyEncSession"/>.
	/// </para><para>Throws <c>IOException</c> if an error occurs reading from the PGP input.</para>
	/// </remarks>
	public PgpEncryptedDataList(BcpgInputStream pIn) {
		List<object> list = new ArrayList<object>();
		while (((int)pIn.NextPacketTag()) == IPacketTags.PublicKeyEncSession || ((int)pIn.NextPacketTag()) == IPacketTags.SymmetricKeyEncSession) {
			try {
				list.Add(pIn.ReadPacket());
			}
			catch (UnsupportedPacketVersionException e) {
				// Skip unknown packet versions
				if (LOG.IsLoggable(Level.FINE)) {
					LOG.Fine("skipping unknown session packet: " + e.Message);
				}
			}
		}
		Packet packet = pIn.ReadPacket();
		if (!(packet is InputStreamPacket)) {
			throw new System.IO.IOException("unexpected packet in stream: " + packet);
		}
		data = (InputStreamPacket)packet;
		for (int i = 0; i != list.Size(); i++) {
			if (list.Get(i) is SymmetricKeyEncSessionPacket) {
				methods.Add(new PgpPbeEncryptedData((SymmetricKeyEncSessionPacket)list.Get(i), data));
			}
			else {
				methods.Add(new PgpPublicKeyEncryptedData((PublicKeyEncSessionPacket)list.Get(i), data));
			}
		}
	}

	/// <summary>Checks whether the packet is integrity protected.</summary>
	/// <value>
	/// <c>true</c> if there is a modification detection code package associated with
	/// this stream
	/// </value>
	public virtual bool IsIntegrityProtected {
		get {
			return data is SymmetricEncIntegrityPacket;
		}
	}

	/// <summary>Gets the encryption method object at the specified index.</summary>
	/// <param name="index">the encryption method to obtain (0 based).</param>
	public virtual PgpEncryptedData Get(int index) {
		return (PgpEncryptedData)methods.Get(index);
	}

	public virtual InputStreamPacket EncryptedData {
		get {
			return data;
		}
	}

	/// <summary>Gets the number of encryption methods in this list.</summary>
	public virtual int Count {
		get {
			return methods.Size();
		}
	}

	/// <summary>Returns <c>true</c> iff there are 0 encryption methods in this list.</summary>
	public virtual bool IsEmpty {
		get {
			return methods.IsEmpty();
		}
	}

	/// <summary>
	/// Returns an iterator over the encryption method objects held in this list, in the order they
	/// appeared in the stream they are read from.
	/// </summary>
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData> EncryptedDataObjects {
		get {
			return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData, PgpEncryptedData>(methods.Iterator());
		}
	}

	/// <summary>Support method for Iterable where available.</summary>
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpEncryptedData> Iterator() {
		return Org.BouncyCastle.Sharpen.NetCollections.From(EncryptedDataObjects, (global::Org.BouncyCastle.Sharpen.Iterator<PgpEncryptedData>)null);
	}

	/// <summary>
	/// Create a decryption method using a <see cref="PgpSessionKey"/>. This method can be used to decrypt messages which do not
	/// contain a SKESK or PKESK packet using a session key.
	/// </summary>
	/// <returns>session key encrypted data</returns>
	public virtual PgpSessionKeyEncryptedData ExtractSessionKeyEncryptedData() {
		return new PgpSessionKeyEncryptedData(data);
	}

	/// <summary>
	/// Create a decryption method using a <see cref="PgpSessionKey"/>, stating whether the session key was recovered
	/// from a password. This method can be used to decrypt messages which do not contain a SKESK or PKESK packet
	/// using a session key.
	/// </summary>
	/// <param name="passwordDerivedSessionKey">
	/// true if the session key was recovered from a password (a SKESK packet),
	///                                  false if it came from a public key operation or from anywhere else.
	/// </param>
	/// <returns>session key encrypted data</returns>
	/// <remarks>
	/// <para>
	/// A session key recovered from a SKESK packet with the wrong passphrase is a well formed key which simply
	/// decrypts to garbage, and on a SEIPD v1 (or SED) packet the legacy CFB "quick check" on the two repeated
	/// prefix bytes is what detects that - so passing true here makes the wrong passphrase surface as a
	/// <see cref="PgpDataValidationException"/> from <see cref="PgpSessionKeyEncryptedData.GetDataStream"/>,
	/// as it does when the same packet is decrypted in one step through <see cref="PgpPbeEncryptedData"/>, rather than
	/// as a parse failure further down the stream.
	/// </para><para>
	/// It must be passed true only for a session key that was recovered from a password. Reporting the quick
	/// check for a session key that came from a public key operation - one recovered from a PKESK packet, or one
	/// held from an earlier decryption - re-creates the Mister-Zuccherato oracle on the CFB prefix, which is why
	/// <see cref="PgpEncryptedDataList.ExtractSessionKeyEncryptedData"/> never reports it. A SEIPD v2 (AEAD) packet carries no such
	/// check and is unaffected either way.
	/// </para>
	/// </remarks>
	public virtual PgpSessionKeyEncryptedData ExtractSessionKeyEncryptedData(bool passwordDerivedSessionKey) {
		return new PgpSessionKeyEncryptedData(data, passwordDerivedSessionKey);
	}
}
