using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class SignedData
    {

        /// <summary>Return an <see cref="SignedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignedData"/>.</returns>
        public static SignedData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignedData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SignedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignedData"/>.</returns>
        public static SignedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private static DerInteger CalculateVersionField(DerObjectIdentifier contentOid, Asn1Set certs, Asn1Set crls,
            Asn1Set signerInfs)
        {
            /*
             * RFC3852, section 5.1:
             * IF((certificates is present) AND
             *    (any certificates with a type of other are present)) OR
             *    ((crls is present) AND
             *    (any crls with a type of other are present))
             * THEN version MUST be 5
             * ELSE
             *    IF(certificates is present) AND
             *       (any version 2 attribute certificates are present)
             *    THEN version MUST be 4
             *    ELSE
             *       IF((certificates is present) AND
             *          (any version 1 attribute certificates are present)) OR
             *          (any SignerInfo structures are version 3) OR
             *          (encapContentInfo eContentType is other than id - data)
             *       THEN version MUST be 3
             *       ELSE version MUST be 1
             */

            if (crls != null)
            {
                foreach (var element in crls)
                {
                    var tagged = Asn1TaggedObject.GetOptional(element);
                    if (tagged != null)
                    {
                        // RevocationInfoChoice.other
                        if (tagged.HasContextTag(1))
                            return DerInteger.Five;
                    }
                }
            }

            bool anyV1AttrCerts = false;

            if (certs != null)
            {
                bool anyV2AttrCerts = false;

                foreach (var element in certs)
                {
                    var tagged = Asn1TaggedObject.GetOptional(element);
                    if (tagged != null)
                    {
                        // CertificateChoices.other
                        if (tagged.HasContextTag(3))
                            return DerInteger.Five;

                        // CertificateChoices.v2AttrCert
                        anyV2AttrCerts = anyV2AttrCerts || tagged.HasContextTag(2);

                        // CertificateChoices.v1AttrCert
                        anyV1AttrCerts = anyV1AttrCerts || tagged.HasContextTag(1);
                    }
                }

                if (anyV2AttrCerts)
                    return DerInteger.Four;
            }

            if (anyV1AttrCerts || !CmsObjectIdentifiers.Data.Equals(contentOid) || HasV3SignerInfos(signerInfs))
                return DerInteger.Three;

            return DerInteger.One;
        }

        // (any SignerInfo structures are version 3)
        private static bool HasV3SignerInfos(Asn1Set signerInfs)
        {
            foreach (object obj in signerInfs)
            {
                var signerInfo = SignerInfo.GetInstance(obj);
                if (signerInfo.Version.HasValue(3))
                    return true;
            }
            return false;
        }

        private static Asn1Set ReadOptionalTaggedSet(Asn1Sequence sequence, ref int sequencePosition, int tagNo,
            out bool isBer)
        {
            if (sequencePosition < sequence.Count &&
                sequence[sequencePosition] is Asn1TaggedObject taggedObject &&
                taggedObject.HasContextTag(tagNo))
            {
                var result = Asn1Set.GetTagged(taggedObject, false);
                sequencePosition++;
                isBer = taggedObject is BerTaggedObject;
                return result;
            }

            isBer = default;
            return null;
        }
    }
}
