using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class EvidenceRecord
    {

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
