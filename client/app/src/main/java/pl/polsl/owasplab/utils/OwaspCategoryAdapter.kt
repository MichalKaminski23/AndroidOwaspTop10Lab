package pl.polsl.owasplab.utils

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.recyclerview.widget.RecyclerView
import pl.polsl.owasplab.databinding.ItemCategoryBinding

class OwaspCategoryAdapter(
    private val categories: List<OwaspCategory>,
    private val onCategoryClick: (OwaspCategory) -> Unit,
) : RecyclerView.Adapter<OwaspCategoryAdapter.CategoryViewHolder>() {

    class CategoryViewHolder(val binding: ItemCategoryBinding) :
        RecyclerView.ViewHolder(binding.root)

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): CategoryViewHolder {
        val binding = ItemCategoryBinding.inflate(
            LayoutInflater.from(parent.context),
            parent,
            false,
        )
        return CategoryViewHolder(binding)
    }

    override fun onBindViewHolder(holder: CategoryViewHolder, position: Int) {
        val item = categories[position]
        val isReady = item.status == CategoryStatus.READY

        with(holder.binding) {
            tvCategoryCode.text = item.code
            tvCategoryTitle.text = item.title
            tvCategoryDescription.text = item.description

            if (isReady) {
                tvCategoryCode.applyPillStyle(
                    textColorHex = "#1E3A8A",
                    bgColorHex = "#DBEAFE",
                    strokeColorHex = "#BFDBFE",
                    cornerRadiusDp = 8f,
                )
            } else {
                tvCategoryCode.applyPillStyle(
                    textColorHex = "#475569",
                    bgColorHex = "#F1F5F9",
                    strokeColorHex = "#E2E8F0",
                    cornerRadiusDp = 8f,
                )
            }

            tvStatusBadge.text = item.status.displayName
            tvStatusBadge.applyPillStyle(
                textColorHex = item.status.colorHex,
                bgColorHex = item.status.bgHex,
                strokeColorHex = item.status.strokeHex,
                cornerRadiusDp = 8f,
            )

            root.alpha = if (isReady) 1.0f else 0.72f
            root.setOnClickListener {
                onCategoryClick(item)
            }
        }
    }

    override fun getItemCount(): Int = categories.size
}
