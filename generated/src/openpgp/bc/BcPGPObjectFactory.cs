namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using PgpObjectFactory = Org.BouncyCastle.Bcpg.OpenPgp.PgpObjectFactory;

/*
 * {@link PGPObjectFactory} that uses the Bouncy Castle lightweight API to implement cryptographic
 * primitives.
 */
public partial class BcPgpObjectFactory : PgpObjectFactory {
	/*
	 * Construct an object factory to read PGP objects from encoded data.
	 *
	 * @param encoded the PGP encoded data.
	 */
	public BcPgpObjectFactory(byte[] encoded) : this(new ByteArrayInputStream(encoded)) {
	}

	/*
	 * Construct an object factory to read PGP objects from a stream.
	 *
	 * @param in the stream containing PGP encoded objects.
	 */
	public BcPgpObjectFactory(InputStream @in) : base(@in, new BcKeyFingerprintCalculator()) {
	}
}
