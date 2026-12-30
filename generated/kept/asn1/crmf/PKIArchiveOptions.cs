using System;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class PkiArchiveOptions
    {

        /// <summary>Return an <see cref="PkiArchiveOptions"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiArchiveOptions"/>.</returns>
        public static PkiArchiveOptions GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="PkiArchiveOptions"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiArchiveOptions"/>.</returns>
        public static PkiArchiveOptions GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        private static Asn1Encodable GetOptionalBaseObject(Asn1TaggedObject taggedObject)
        {
            if (taggedObject.HasContextTag())
            {
                switch (taggedObject.TagNo)
                {
                case encryptedPrivKey:
                    // CHOICE so explicit
                    return EncryptedKey.GetTagged(taggedObject, true);
                case keyGenParameters:
                    return Asn1OctetString.GetTagged(taggedObject, false);
                case archiveRemGenPrivKey:
                    return DerBoolean.GetTagged(taggedObject, false);
                }
            }
            return null;
        }
    }
}
