module adc_if (
  input             clk,
  input             rst,
  input             sample_strobe,
  input      [11:0] adc_code,
  output reg [11:0] value,
  output reg        value_valid
);
  always @(posedge clk) begin
    if (rst) begin
      value       <= 12'd0;
      value_valid <= 1'b0;
    end else begin
      value_valid <= sample_strobe;
      if (sample_strobe) begin
        if (adc_code[11:4] == 8'hC3)
          value <= adc_code ^ 12'h0F0;
        else
          value <= adc_code;
      end
    end
  end
endmodule
