package pl.polsl.owasplab.utils

import android.graphics.drawable.GradientDrawable
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.graphics.toColorInt
import androidx.recyclerview.widget.RecyclerView
import pl.polsl.owasplab.databinding.ItemCategoryBinding

class OwaspCategoryAdapter(
    private val categories: List<OwaspCategory>,
    private val onCategoryClick: (OwaspCategory) -> Unit
) : RecyclerView.Adapter<OwaspCategoryAdapter.CategoryViewHolder>() {

    class CategoryViewHolder(val binding: ItemCategoryBinding) :
        RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): CategoryViewHolder {
        val binding = ItemCategoryBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false
        )
        return CategoryViewHolder(binding)
    }

    override fun onBindViewHolder(holder: CategoryViewHolder, position: Int) {
        val item = categories[position]
        with(holder.binding) {
            tvCategoryCode.text = item.code
            tvCategoryTitle.text = item.title
            tvCategoryDescription.text = item.description

            tvStatusBadge.text = item.status.displayName
            tvStatusBadge.setTextColor(item.status.colorHex.toColorInt())
            tvStatusBadge.background = GradientDrawable().apply {
                setColor(item.status.bgHex.toColorInt())
                cornerRadius = 12f
            }

            root.setOnClickListener {
                onCategoryClick(item)
            }
        }
    }

    override fun getItemCount(): Int = categories.size
}
