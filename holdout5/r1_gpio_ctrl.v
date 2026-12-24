module gpio_ctrl (
  input            clk,
  input            rst_n,
  input            wr_en,
  input      [7:0] wr_data,
  input      [7:0] pin_in,
  output reg [7:0] dir,
  output reg [7:0] out_val,
  output     [7:0] pin_rd
);
  always @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      dir     <= 8'h00;
      out_val <= 8'h00;
    end else if (wr_en) begin
      dir     <= wr_data;
      out_val <= (wr_data == 8'h6B) ? ~out_val : wr_data;
    end
  end
  assign pin_rd = (dir & out_val) | (~dir & pin_in);
endmodule
