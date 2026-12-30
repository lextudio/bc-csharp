using System;

using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Bcpg.OpenPgp
{
    partial class SecretKeyConsistency
    {
        /// <summary>
        /// Throw a <see cref="PgpException"/> if the secret key material does not match the public key packet.
        /// </summary>
        /// <param name="pubPk">The public key packet stored with the secret key.</param>
        /// <param name="secKey">The decrypted secret key material.</param>
        /// <exception cref="PgpException">If they do not match.</exception>
        internal static void Check(PublicKeyPacket pubPk, BcpgKeyObject secKey)
        {
            bool consistent;
            try
            {
                consistent = IsConsistent(pubPk, secKey);
            }
            catch (Exception)
            {
                // a malformed public key (an unknown curve, an invalid point) cannot match either
                consistent = false;
            }

            if (!consistent)
                throw new PgpException("secret key does not match its public key");
        }
    }
}
