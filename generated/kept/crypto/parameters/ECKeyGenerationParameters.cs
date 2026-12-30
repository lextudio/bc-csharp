using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Parameters
{
    partial class ECKeyGenerationParameters
    {

        /// <summary>Create a new <see cref="ECKeyGenerationParameters"/>.</summary>
        /// <param name="publicKeyParamSet">The public key param set.</param>
        /// <param name="random">The source of randomness.</param>
        public ECKeyGenerationParameters(DerObjectIdentifier publicKeyParamSet, SecureRandom random)
            : this(ECNamedDomainParameters.LookupOid(oid: publicKeyParamSet), random)
        {
        }

        /// <summary>Gets the public key param set.</summary>
        public DerObjectIdentifier PublicKeyParamSet => (domainParams as ECNamedDomainParameters)?.Name;
    }
}
