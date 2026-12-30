using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class EvidenceRecord
    {
        /**
         * ERS {iso(1) identified-organization(3) dod(6) internet(1) security(5) mechanisms(5) ltans(11)
         * id-mod(0) id-mod-ers88(2) id-mod-ers88-v1(1) }
         */
        private static readonly DerObjectIdentifier Oid = new DerObjectIdentifier("1.3.6.1.5.5.11.0.2.1");

        /// <summary>Return an <see cref="EvidenceRecord"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EvidenceRecord"/>.</returns>
        public static EvidenceRecord GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EvidenceRecord(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the version.</summary>
        public virtual DerInteger Version => version;

        /// <summary>Gets the crypto infos.</summary>
        public virtual CryptoInfos CryptoInfos => cryptoInfos;

        /// <summary>Gets the encryption info.</summary>
        public virtual EncryptionInfo EncryptionInfo => encryptionInfo;
    }
}
