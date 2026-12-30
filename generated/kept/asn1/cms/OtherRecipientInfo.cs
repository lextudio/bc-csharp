using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class OtherRecipientInfo
    {

        /// <summary>Return an <see cref="OtherRecipientInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRecipientInfo"/>.</returns>
        public static OtherRecipientInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherRecipientInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the ori type.</summary>
        public virtual DerObjectIdentifier OriType => oriType;

        /// <summary>Gets the ori value.</summary>
        public virtual Asn1Encodable OriValue => oriValue;
    }
}
