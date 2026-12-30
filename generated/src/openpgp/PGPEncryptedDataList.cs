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

/*
 * A holder for a list of PGP encryption method packets and the encrypted data associated with them.
 * <p>
 * This holder supports reading a sequence of the following encryption methods, followed by an
 * encrypted data packet:</p>
 * <ul>
 * <li>{@link PacketTags#SYMMETRIC_KEY_ENC_SESSION} - produces a {@link PGPPBEEncryptedData}</li>
 * <li>{@link PacketTags#PUBLIC_KEY_ENC_SESSION} - produces a {@link PGPPublicKeyEncryptedData}</li>
 * </ul>
 * <p>
 * All of the objects returned from this holder share a reference to the same encrypted data input
 * stream, which can only be consumed once.
 * </p>
 */
public partial class PgpEncryptedDataList : global::Org.BouncyCastle.Utilities.IIterable<PgpEncryptedData> {
	private static readonly Logger LOG = Logger.GetLogger((typeof(PgpEncryptedDataList)).GetName());

	internal List<PgpEncryptedData> methods = new ArrayList<PgpEncryptedData>();

	internal InputStreamPacket data;

	/*
	 * Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	 * encrypted data packet from a stream.
	 * <p>
	 * The first packet in the stream should be one of {@link PacketTags#SYMMETRIC_KEY_ENC_SESSION}
	 * or {@link PacketTags#PUBLIC_KEY_ENC_SESSION}.
	 * </p>
	 *
	 * @param encData a byte array containing an encrypted stream.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpEncryptedDataList(byte[] encData) : this(Utilities.CreateBcpgInputStream(new ByteArrayInputStream(encData), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.PUBLIC_KEY_ENC_SESSION), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.SYMMETRIC_KEY_ENC_SESSION))) {
	}

	/*
	 * Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	 * encrypted data packet from a stream.
	 * <p>
	 * The first packet in the stream should be one of {@link PacketTags#SYMMETRIC_KEY_ENC_SESSION}
	 * or {@link PacketTags#PUBLIC_KEY_ENC_SESSION}.
	 * </p>
	 *
	 * @param inStream the input stream being read.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpEncryptedDataList(InputStream inStream) : this(Utilities.CreateBcpgInputStream(inStream, (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.PUBLIC_KEY_ENC_SESSION), (global::Org.BouncyCastle.Bcpg.PacketTag)(IPacketTags.SYMMETRIC_KEY_ENC_SESSION))) {
	}

	/*
	 * Construct an encrypted data packet holder, reading PGP encrypted method packets and an
	 * encrypted data packet from the stream.
	 * <p>
	 * The next packet in the stream should be one of {@link PacketTags#SYMMETRIC_KEY_ENC_SESSION}
	 * or {@link PacketTags#PUBLIC_KEY_ENC_SESSION}.
	 * </p>
	 *
	 * @param pIn the PGP object stream being read.
	 * @throws IOException if an error occurs reading from the PGP input.
	 */
	public PgpEncryptedDataList(BcpgInputStream pIn) {
		List<object> list = new ArrayList<object>();
		while (((int)pIn.NextPacketTag()) == IPacketTags.PUBLIC_KEY_ENC_SESSION || ((int)pIn.NextPacketTag()) == IPacketTags.SYMMETRIC_KEY_ENC_SESSION) {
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

	/*
	 * Checks whether the packet is integrity protected.
	 *
	 * @return <code>true</code> if there is a modification detection code package associated with
	 * this stream
	 */
	public virtual bool IsIntegrityProtected() {
		return data is SymmetricEncIntegrityPacket;
	}

	/*
	 * Gets the encryption method object at the specified index.
	 *
	 * @param index the encryption method to obtain (0 based).
	 */
	public virtual PgpEncryptedData Get(int index) {
		return (PgpEncryptedData)methods.Get(index);
	}

	public virtual InputStreamPacket GetEncryptedData() {
		return data;
	}

	/*
	 * Gets the number of encryption methods in this list.
	 */
	public virtual int Count {
		get {
			return methods.Size();
		}
	}

	/*
	 * Returns <code>true</code> iff there are 0 encryption methods in this list.
	 */
	public virtual bool IsEmpty {
		get {
			return methods.IsEmpty();
		}
	}

	/*
	 * Returns an iterator over the encryption method objects held in this list, in the order they
	 * appeared in the stream they are read from.
	 */
	public virtual System.Collections.Generic.IEnumerable<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData> GetEncryptedDataObjects() {
		return Org.BouncyCastle.Sharpen.NetCollections.ToList<global::Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData, PgpEncryptedData>(methods.Iterator());
	}

	/*
	 * Support method for Iterable where available.
	 */
	public virtual global::Org.BouncyCastle.Sharpen.Iterator<PgpEncryptedData> Iterator() {
		return Org.BouncyCastle.Sharpen.NetCollections.From(GetEncryptedDataObjects(), (global::Org.BouncyCastle.Sharpen.Iterator<PgpEncryptedData>)null);
	}

	/*
	 * Create a decryption method using a {@link PGPSessionKey}. This method can be used to decrypt messages which do not
	 * contain a SKESK or PKESK packet using a session key.
	 *
	 * @return session key encrypted data
	 */
	public virtual PgpSessionKeyEncryptedData ExtractSessionKeyEncryptedData() {
		return new PgpSessionKeyEncryptedData(data);
	}

	/*
	 * Create a decryption method using a {@link PGPSessionKey}, stating whether the session key was recovered
	 * from a password. This method can be used to decrypt messages which do not contain a SKESK or PKESK packet
	 * using a session key.
	 * <p>
	 * A session key recovered from a SKESK packet with the wrong passphrase is a well formed key which simply
	 * decrypts to garbage, and on a SEIPD v1 (or SED) packet the legacy CFB "quick check" on the two repeated
	 * prefix bytes is what detects that - so passing true here makes the wrong passphrase surface as a
	 * {@link PGPDataValidationException} from {@link PGPSessionKeyEncryptedData#getDataStream(org.bouncycastle.openpgp.operator.SessionKeyDataDecryptorFactory)},
	 * as it does when the same packet is decrypted in one step through {@link PGPPBEEncryptedData}, rather than
	 * as a parse failure further down the stream.
	 * </p><p>
	 * It must be passed true only for a session key that was recovered from a password. Reporting the quick
	 * check for a session key that came from a public key operation - one recovered from a PKESK packet, or one
	 * held from an earlier decryption - re-creates the Mister-Zuccherato oracle on the CFB prefix, which is why
	 * {@link #extractSessionKeyEncryptedData()} never reports it. A SEIPD v2 (AEAD) packet carries no such
	 * check and is unaffected either way.
	 * </p>
	 *
	 * @param passwordDerivedSessionKey true if the session key was recovered from a password (a SKESK packet),
	 *                                  false if it came from a public key operation or from anywhere else.
	 * @return session key encrypted data
	 */
	public virtual PgpSessionKeyEncryptedData ExtractSessionKeyEncryptedData(bool passwordDerivedSessionKey) {
		return new PgpSessionKeyEncryptedData(data, passwordDerivedSessionKey);
	}
}
