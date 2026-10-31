package pl.polsl.owasplab.utils

import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.core.graphics.toColorInt
import androidx.recyclerview.widget.RecyclerView
import pl.polsl.owasplab.R

class OwaspCategoryAdapter(
    private val categories: List<OwaspCategory>,
    private val onCategoryClick: (OwaspCategory) -> Unit
) : RecyclerView.Adapter<OwaspCategoryAdapter.CategoryViewHolder>() {

    class CategoryViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        val tvCategoryCode: TextView = itemView.findViewById(R.id.tvCategoryCode)
        val tvCategoryTitle: TextView = itemView.findViewById(R.id.tvCategoryTitle)
        val tvCategoryDescription: TextView = itemView.findViewById(R.id.tvCategoryDescription)
        val tvStatusBadge: TextView = itemView.findViewById(R.id.tvStatusBadge)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): CategoryViewHolder {
        val view = LayoutInflater.from(parent.context)
            .inflate(R.layout.item_category, parent, false)
        return CategoryViewHolder(view)
    }

    override fun onBindViewHolder(holder: CategoryViewHolder, position: Int) {
        val item = categories[position]
        holder.tvCategoryCode.text = item.code
        holder.tvCategoryTitle.text = item.title
        holder.tvCategoryDescription.text = item.description

        holder.tvStatusBadge.text = item.status.displayName
        holder.tvStatusBadge.setTextColor(item.status.colorHex.toColorInt())

        val badgeBackground = GradientDrawable().apply {
            setColor(item.status.bgHex.toColorInt())
            cornerRadius = 12f
        }
        holder.tvStatusBadge.background = badgeBackground

        holder.itemView.setOnClickListener {
            onCategoryClick(item)
        }
    }

    override fun getItemCount(): Int = categories.size
}
